"""Settings and the Azure subscriptions received from the admin service."""

import math
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from src.security import Redactor
from src.transfer import InvalidResponse, VaultClient

SERVICE = "azure-mcp"
ENV_PREFIX = "AZURE_MCP"
SCHEMA_VERSION = 1
AUTH_TYPE = "certificate_pem"
PEM_MAX_BYTES = 65536
NAME_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,80}")
LABEL_PATTERN = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9 _.-]{0,79}")
EXPORT_DIR = Path("/tmp/azure-mcp")
EXPORT_MAX_BYTES_CEILING = 4 * 1024**3
EXPORT_TOTAL_MAX_BYTES_CEILING = 16 * 1024**3
EXPORT_MAX_FILES_CEILING = 1000
EXPORT_RETENTION_CEILING = 2592000


class ServiceError(Exception):
    def __init__(self, code: str, message: str, **details):
        super().__init__(message)
        self.code = code
        self.details = details


def parse_bool(raw: str | None = None, *, env_var: str, default: bool = True) -> bool:
    value = os.environ.get(env_var, "") if raw is None else raw
    value = value.strip().lower()
    if not value:
        return default
    if value == "true":
        return True
    if value == "false":
        return False
    raise ValueError(f"{env_var} must be 'true' or 'false'.")


def parse_client_export_dir(raw: str | None = None) -> Path:
    env_var = "AZURE_MCP_CLIENT_EXPORT_DIR"
    value = (os.environ.get(env_var, "") if raw is None else raw).strip()
    if not value:
        return EXPORT_DIR
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(f"{env_var} must be an absolute path without '..'.")
    return path


@dataclass(frozen=True)
class Settings:
    max_sessions: int = 10
    session_idle_timeout: int = 3600
    query_max_results: int = 500
    response_max_bytes: int = 1048576
    request_timeout: int = 30
    max_concurrency: int = 4
    batch_max_calls: int = 20
    enable_file_export: bool = True
    export_dir: Path = EXPORT_DIR
    client_export_dir: Path = EXPORT_DIR
    export_retention: int = 86400
    export_max_bytes: int = 256 * 1024**2
    export_total_max_bytes: int = 4 * 1024**3
    export_max_files: int = 64

    @classmethod
    def from_env(cls):
        defaults = cls()
        ceilings = dict(
            max_sessions=100,
            session_idle_timeout=604800,
            query_max_results=10000000,
            response_max_bytes=16777216,
            request_timeout=300,
            max_concurrency=32,
            batch_max_calls=100,
            export_retention=EXPORT_RETENTION_CEILING,
            export_max_bytes=EXPORT_MAX_BYTES_CEILING,
            export_total_max_bytes=EXPORT_TOTAL_MAX_BYTES_CEILING,
            export_max_files=EXPORT_MAX_FILES_CEILING,
        )
        values = {}
        for name, ceiling in ceilings.items():
            value = int(os.environ.get(f"AZURE_MCP_{name.upper()}", getattr(defaults, name)))
            if not 1 <= value <= ceiling:
                raise ValueError(f"AZURE_MCP_{name.upper()} must be between 1 and {ceiling}.")
            values[name] = value
        values["enable_file_export"] = parse_bool(
            env_var="AZURE_MCP_ENABLE_FILE_EXPORT", default=True
        )
        values["client_export_dir"] = parse_client_export_dir()
        return cls(**values)


class InvalidEntry(ValueError):
    """A rejected vault entry. Messages name the item and field, never the value."""

    def __init__(self, message: str, field: str | None = None):
        super().__init__(message)
        self.field = field


@dataclass(frozen=True)
class Profile:
    name: str
    tenant_id: str
    client_id: str
    subscription_id: str
    certificate_data: bytes = field(repr=False)
    certificate_expires: str
    certificate_label: str
    certificate_thumbprint: str

    def metadata(self):
        remaining = (
            datetime.fromisoformat(self.certificate_expires) - datetime.now(UTC)
        ).total_seconds()
        status = "expired" if remaining <= 0 else "expiring" if remaining <= 30 * 86400 else "valid"
        days = max(0, math.ceil(remaining / 86400))
        result = {
            "profile": self.name,
            "tenant_id": self.tenant_id,
            "client_id": self.client_id,
            "subscription_id": self.subscription_id,
            "certificate_expires": self.certificate_expires,
            "certificate_label": self.certificate_label,
            "certificate_thumbprint": self.certificate_thumbprint,
            "certificate_status": status,
            "certificate_days_remaining": days,
        }
        if status != "valid":
            result["certificate_warning"] = {
                "code": "CERTIFICATE_EXPIRED" if status == "expired" else "CERTIFICATE_EXPIRING",
                "profile": self.name,
                "expires_at": self.certificate_expires,
                "days_remaining": days,
                "message": f"Certificate for profile {self.name} expired at {self.certificate_expires}."
                if status == "expired"
                else f"Certificate for profile {self.name} expires in {days} days, at {self.certificate_expires}.",
                "renewal": {
                    "guide": "README.md#renew-a-certificate",
                    "client_id": self.client_id,
                    "certificate_label": self.certificate_label,
                    "certificate_thumbprint": self.certificate_thumbprint,
                    "steps": [
                        "Keep the existing application, service principal and role assignments.",
                        "Generate a new RSA key and certificate, combine them into one PEM file and back it up securely.",
                        f"Add only the new public certificate to the Entra application: az ad app credential reset --id {self.client_id} --append --cert @<new-name>.crt --output none",
                        f"In the admin service, replace the certificate for profile {self.name} with the new PEM file.",
                        "Close and reopen this profile; existing sessions retain their old certificate snapshot.",
                    ],
                },
            }
        return result

    def check_certificate(self):
        metadata = self.metadata()
        if metadata["certificate_status"] == "expired":
            raise ServiceError(
                "CERTIFICATE_EXPIRED", metadata["certificate_warning"]["message"], **metadata
            )


def register_pem(pem: str, redactor: Redactor) -> None:
    """Register PEM material so whole, reformatted and partial copies are all redacted."""
    redactor.register(pem)
    for block in re.findall(r"-----BEGIN [^-]+-----(.*?)-----END [^-]+-----", pem, re.S):
        lines = block.split()
        redactor.register("".join(lines))
        # Short final lines could match unrelated text.
        redactor.register(*(line for line in lines if len(line) >= 16))


def load_certificate(item: str, pem: str, redactor: Redactor) -> x509.Certificate:
    """Validate a combined RSA private key and certificate and return the certificate."""
    if not isinstance(pem, str) or not 0 < len(pem.encode()) <= PEM_MAX_BYTES:
        raise InvalidEntry(
            f"{item}: the PEM file is empty or larger than {PEM_MAX_BYTES} bytes.", "pem"
        )
    # Parsing errors can quote their input, so register it first and discard their text.
    register_pem(pem, redactor)
    try:
        certificate = x509.load_pem_x509_certificate(pem.encode())
    except ValueError:
        raise InvalidEntry(f"{item}: the PEM file has no valid certificate.", "pem") from None
    try:
        key = serialization.load_pem_private_key(pem.encode(), password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise InvalidEntry(f"{item}: the PEM file has no unencrypted private key.", "pem") from None
    public_key = certificate.public_key()
    if not isinstance(key, rsa.RSAPrivateKey) or not isinstance(public_key, rsa.RSAPublicKey):
        raise InvalidEntry(f"{item}: the private key and certificate must use RSA.", "pem")
    if key.public_key().public_numbers() != public_key.public_numbers():
        raise InvalidEntry(f"{item}: the private key does not match the certificate.", "pem")
    return certificate


def empty_payload() -> dict:
    return {"schema_version": SCHEMA_VERSION, "profiles": {}}


def parse_payload(payload: dict, redactor: Redactor) -> dict[str, Profile]:
    """Validate vault contents and return usable profiles.

    Profiles with an unknown sign-in type are skipped so a newer admin service can add them.
    """
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise InvalidEntry("The vault schema version is not supported.")
    entries = payload.get("profiles")
    if not isinstance(entries, dict):
        raise InvalidEntry("The vault has no valid profiles section.")
    profiles = {}
    for name, entry in entries.items():
        if not NAME_PATTERN.fullmatch(name):
            raise InvalidEntry("Names use 1 to 80 letters, digits, hyphens or underscores.", "name")
        item = f"Profile {name}"
        auth = entry.get("auth") if isinstance(entry, dict) else None
        if not isinstance(auth, dict) or not isinstance(auth.get("type"), str):
            raise InvalidEntry(f"{item}: sign-in type is missing.")
        if auth["type"] != AUTH_TYPE:
            continue
        if set(entry) - {"updated_at"} != {"tenant_id", "client_id", "subscription_id", "auth"}:
            raise InvalidEntry(f"{item}: fields do not match its type.")
        if set(auth) - {"updated_at"} != {"type", "pem", "label"}:
            raise InvalidEntry(f"{item}: certificate fields do not match its type.")
        for key in ("tenant_id", "client_id", "subscription_id"):
            try:
                valid = str(UUID(entry[key])) == entry[key]
            except (ValueError, TypeError, AttributeError):
                valid = False
            if not valid:
                raise InvalidEntry(f"{item}: {key} must be a lowercase UUID.", key)
        if not isinstance(auth["label"], str) or not LABEL_PATTERN.fullmatch(auth["label"]):
            raise InvalidEntry(
                f"{item}: the certificate label must be 1 to 80 letters, digits, spaces, dots, hyphens or underscores.",
                "label",
            )
        certificate = load_certificate(item, auth["pem"], redactor)
        profiles[name] = Profile(
            name,
            entry["tenant_id"],
            entry["client_id"],
            entry["subscription_id"],
            auth["pem"].encode(),
            certificate.not_valid_after_utc.isoformat(),
            auth["label"],
            certificate.fingerprint(hashes.SHA256()).hex(),
        )
    return profiles


class Profiles:
    """Profiles pulled from the admin service each time they are listed or opened."""

    def __init__(self, redactor: Redactor, client: VaultClient):
        self.redactor = redactor
        self.client = client

    def load(self) -> tuple[dict[str, Profile], list[dict]]:
        """Return current profiles and any warnings about where they came from."""
        try:
            pulled = self.client.pull()
        except InvalidResponse:
            raise ServiceError(
                "CONFIGURATION_ERROR",
                "The admin service rejected this service's request or returned an invalid response; check the admin URL and shared secret on both services.",
            ) from None
        warnings = []
        if not pulled.available:
            warnings.append(
                {
                    "code": "VAULT_UNAVAILABLE",
                    "message": "The admin service is unavailable; showing the last accounts received, if any.",
                    "last_pulled_at": pulled.pulled_at,
                }
            )
        if pulled.payload is None:
            return {}, warnings
        try:
            profiles = parse_payload(pulled.payload, self.redactor)
        except InvalidEntry:
            raise ServiceError(
                "CONFIGURATION_ERROR",
                "The admin service returned accounts this version cannot use.",
            ) from None
        if not profiles:
            warnings.append(
                {
                    "code": "VAULT_EMPTY",
                    "message": "No usable profiles are configured; add one in the admin service.",
                }
            )
        return profiles, warnings

    def read(self) -> dict[str, Profile]:
        return self.load()[0]

    def select(self, name: str) -> Profile:
        profiles, warnings = self.load()
        if name not in profiles:
            raise ServiceError(
                "INVALID_PROFILE",
                "Select a named profile from azure_list_profiles; there is no default identity.",
                **({"warnings": warnings} if warnings else {}),
            )
        return profiles[name]
