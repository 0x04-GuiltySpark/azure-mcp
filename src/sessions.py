"""Independent subscription sessions; no ambient or interactive credential providers."""

import json
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from threading import RLock

import httpx

from src.configuration import Profile, ServiceError, Settings
from src.operations import ARM_SCOPE, OPERATIONS, build_url


class ArmClient:
    def __init__(self, credential, settings: Settings, redactor):
        self.credential = credential
        self.settings = settings
        self.redactor = redactor
        self.http = httpx.Client(
            timeout=settings.request_timeout, follow_redirects=False, trust_env=False
        )

    def get(self, url):
        try:
            token = self.credential.get_token(ARM_SCOPE).token
        except Exception:
            raise ServiceError(
                "AUTHENTICATION_ERROR",
                "Certificate authentication failed; check tenant/client IDs, certificate registration, expiry and Entra connectivity.",
            ) from None
        self.redactor.register(token)
        with self.http.stream("GET", url, headers={"Authorization": f"Bearer {token}"}) as response:
            chunks = bytearray()
            for chunk in response.iter_bytes():
                if len(chunks) + len(chunk) > 16 * 1024 * 1024:
                    raise ServiceError(
                        "RESPONSE_LIMIT",
                        "One ARM response exceeds the 16 MiB page limit; use narrower filters.",
                    )
                chunks.extend(chunk)
            if response.status_code != 200:
                # Do not echo Azure error bodies, URLs, challenge headers or credentials.
                raise ServiceError(
                    "AZURE_ERROR",
                    "ARM read failed; check the reporting role, resource and service availability.",
                    http_status=response.status_code,
                    request_id=response.headers.get("x-ms-request-id"),
                )
            try:
                result = json.loads(chunks)
                if not isinstance(result, dict):
                    raise ValueError
                return result
            except (ValueError, UnicodeError):
                raise ServiceError(
                    "INVALID_RESPONSE", "ARM returned an invalid JSON object."
                ) from None

    def close(self):
        self.http.close()
        self.credential.close()


def certificate_client(profile: Profile, settings: Settings, redactor):
    # This is the sole credential provider; never use DefaultAzureCredential or CLI credentials.
    from azure.identity import CertificateCredential

    credential = CertificateCredential(
        tenant_id=profile.tenant_id,
        client_id=profile.client_id,
        certificate_data=profile.certificate_data,
        authority="https://login.microsoftonline.com",
        additionally_allowed_tenants=[],
        retry_total=0,
        connection_timeout=min(10, settings.request_timeout),
        read_timeout=settings.request_timeout,
    )
    return ArmClient(credential, settings, redactor)


@dataclass
class SubscriptionSession:
    session_id: str
    profile: Profile
    client: ArmClient = field(repr=False)
    subscription_name: str
    created_at: float
    last_used: float
    lock: RLock = field(default_factory=RLock, repr=False)
    users: int = 0

    def metadata(self):
        return self.profile.metadata() | {
            "session_id": self.session_id,
            "subscription_name": self.subscription_name,
            "created_at": self.created_at,
            "last_used": self.last_used,
            "status": "active",
        }


class Sessions:
    def __init__(self, settings, profiles, redactor):
        self.settings, self.profiles, self.redactor = settings, profiles, redactor
        self._sessions = {}
        self._lock = RLock()
        self._opening = 0

    def open(self, profile_name):
        profile = self.profiles.select(profile_name)
        profile.check_certificate()
        with self._lock:
            self._expire()
            if len(self._sessions) + self._opening >= self.settings.max_sessions:
                raise ServiceError(
                    "SESSION_LIMIT", "Close an active session before opening another."
                )
            self._opening += 1
        client = None
        try:
            client = certificate_client(profile, self.settings, self.redactor)
            identity = client.get(
                build_url(OPERATIONS["subscriptions"]["get"], profile.subscription_id, {})
            )
            if (
                identity.get("subscriptionId", "").lower() != profile.subscription_id
                or identity.get("tenantId", "").lower() != profile.tenant_id
            ):
                raise ServiceError(
                    "IDENTITY_MISMATCH",
                    "ARM subscription/tenant do not match the selected profile.",
                )
            now = time.time()
            session = SubscriptionSession(
                uuid.uuid4().hex, profile, client, identity.get("displayName", ""), now, now
            )
            with self._lock:
                self._sessions[session.session_id] = session
            return session.metadata()
        except BaseException:
            if client is not None:
                client.close()
            raise
        finally:
            with self._lock:
                self._opening -= 1

    def _expire(self):
        for key, session in list(self._sessions.items()):
            if (
                not session.users
                and time.time() - session.last_used >= self.settings.session_idle_timeout
            ):
                session.client.close()
                del self._sessions[key]

    def _find(self, session_id):
        if not session_id:
            raise ServiceError("SESSION_REQUIRED", "Provide a session_id from azure_open_session.")
        if session_id not in self._sessions:
            raise ServiceError(
                "SESSION_NOT_FOUND",
                "Session was closed or lost after restart. Explicitly reopen the same profile and verify its identity.",
                reopen_required=True,
            )
        session = self._sessions[session_id]
        if (
            not session.users
            and time.time() - session.last_used >= self.settings.session_idle_timeout
        ):
            session.client.close()
            del self._sessions[session_id]
            raise ServiceError(
                "SESSION_EXPIRED",
                "Explicitly reopen the selected profile and verify identity.",
                reopen_required=True,
            )
        return session

    @contextmanager
    def use(self, session_id):
        with self._lock:
            session = self._find(session_id)
            session.profile.check_certificate()
            session.users += 1
        try:
            with session.lock:
                yield session
        finally:
            with self._lock:
                session.last_used = time.time()
                session.users -= 1

    def list(self):
        with self._lock:
            self._expire()
            return [session.metadata() for session in self._sessions.values()]

    def info(self, session_id):
        with self._lock:
            return self._find(session_id).metadata()

    def close(self, session_id):
        with self._lock:
            session = self._find(session_id)
            if session.users:
                raise ServiceError(
                    "SESSION_BUSY", "Wait for the active query before closing this session."
                )
            session.client.close()
            del self._sessions[session_id]
        return {"session_id": session_id, "status": "closed"}
