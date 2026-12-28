"""Explicit subscription profiles and private certificate snapshots."""

import math
import os
import re
import stat
import tomllib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from src.security import Redactor

AZURE_DIRECTORY = Path("/config/.azure")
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


def parse_export_dir(
    raw: str | None = None,
    *,
    env_var: str = "AZURE_MCP_CLIENT_EXPORT_DIR",
    default: Path = EXPORT_DIR,
) -> Path:
    value = os.environ.get(env_var, "") if raw is None else raw
    value = value.strip()
    if not value:
        return default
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
        export_dir = parse_export_dir(env_var="AZURE_MCP_CONTAINER_EXPORT_DIR", default=EXPORT_DIR)
        values["export_dir"] = export_dir
        values["client_export_dir"] = parse_export_dir(
            env_var="AZURE_MCP_CLIENT_EXPORT_DIR", default=export_dir
        )
        return cls(**values)


@dataclass(frozen=True)
class Profile:
    name: str
    tenant_id: str
    client_id: str
    subscription_id: str
    certificate_data: bytes = field(repr=False)
    certificate_expires: str
    certificate_file: str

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
            "certificate_file": self.certificate_file,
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
                    "config_file": "profiles.toml",
                    "current_certificate_file": self.certificate_file,
                    "steps": [
                        "Keep the existing application, service principal and role assignments.",
                        "Generate a new RSA key and certificate using unused filenames in certificates/; combine them into a new PEM and back it up securely.",
                        f"Upload only the new public certificate: az ad app credential reset --id {self.client_id} --append --cert @certificates/<new-name>.crt --output none",
                        f'Set certificate = "<new-name>.pem" in [profiles.{self.name}] in profiles.toml.',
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


def read_private_file(directory: Path, relative: str):
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in directory.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        parts = relative.split("/")
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        with os.fdopen(file_fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("Expected a regular configuration file.")
            data = stream.read(65537)
            if len(data) > 65536:
                raise ValueError("Configuration file is too large.")
            return data
    finally:
        os.close(descriptor)


class Profiles:
    def __init__(self, redactor: Redactor, directory: Path = AZURE_DIRECTORY):
        self.directory = directory
        self.redactor = redactor

    def read(self):
        try:
            config = tomllib.loads(read_private_file(self.directory, "profiles.toml").decode())
            if set(config) != {"profiles"} or not config["profiles"]:
                raise ValueError
            profiles = {}
            for name, data in config["profiles"].items():
                if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", name) or set(data) != {
                    "tenant_id",
                    "client_id",
                    "subscription_id",
                    "certificate",
                }:
                    raise ValueError
                for key in ("tenant_id", "client_id", "subscription_id"):
                    if str(UUID(data[key])) != data[key]:
                        raise ValueError
                if not re.fullmatch(
                    r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,120}\.pem", data["certificate"]
                ):
                    raise ValueError
                pem = read_private_file(self.directory, f"certificates/{data['certificate']}")
                self.redactor.register(pem.decode())
                # Register the raw PEM bodies too, before parsing errors can be logged.
                for block in re.findall(
                    r"-----BEGIN [^-]+-----(.*?)-----END [^-]+-----", pem.decode(), re.S
                ):
                    self.redactor.register("".join(block.split()))
                cert = x509.load_pem_x509_certificate(pem)
                key = serialization.load_pem_private_key(pem, password=None)
                if (
                    not isinstance(key, rsa.RSAPrivateKey)
                    or key.public_key().public_numbers() != cert.public_key().public_numbers()
                ):
                    raise ValueError
                now = datetime.now(UTC)
                if now < cert.not_valid_before_utc:
                    raise ValueError
                profiles[name] = Profile(
                    name,
                    data["tenant_id"],
                    data["client_id"],
                    data["subscription_id"],
                    pem,
                    cert.not_valid_after_utc.isoformat(),
                    f"certificates/{data['certificate']}",
                )
            return profiles
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            raise ServiceError(
                "CONFIGURATION_ERROR",
                "Cannot read valid Azure profiles and matching RSA PEM certificates from the dedicated configuration directory.",
            ) from None

    def select(self, name: str):
        profiles = self.read()
        if name not in profiles:
            raise ServiceError(
                "INVALID_PROFILE",
                "Select a named profile from azure_list_profiles; there is no default identity.",
            )
        return profiles[name]
