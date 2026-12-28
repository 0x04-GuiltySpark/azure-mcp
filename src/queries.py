"""Bounded ARM pages and subscription-bound continuation tokens."""

import base64
import hashlib
import json
import time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from src.configuration import ServiceError
from src.operations import build_url, select_operation, validate_next_link

INLINE_CEILING = 16 * 1024**2
FILE_CEILING = 4 * 1024**3


class _BaseQuery(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    session_id: str
    service: str
    operation: str
    parameters: dict = Field(default_factory=dict)
    max_results: int | None = Field(default=None, ge=1, le=10000000)
    continuation_token: str | None = Field(default=None, max_length=32768)


class Query(_BaseQuery):
    output: Literal["inline", "paginated", "file"] = "inline"
    max_bytes: int | None = Field(default=None, ge=1024, le=FILE_CEILING)


class InlineQuery(_BaseQuery):
    output: Literal["inline", "paginated"] = "inline"
    max_bytes: int | None = Field(default=None, ge=1024, le=INLINE_CEILING)


def encode_token(fingerprint, url, offset):
    return base64.urlsafe_b64encode(
        json.dumps(
            {"query": fingerprint, "url": url, "offset": offset}, separators=(",", ":")
        ).encode()
    ).decode()


def decode_token(token, fingerprint, original_url):
    try:
        data = json.loads(base64.b64decode(token, altchars=b"-_", validate=True))
        if (
            data["query"] != fingerprint
            or type(data["offset"]) is not int
            or not 0 <= data["offset"] <= 10000000
        ):
            raise ValueError
        return validate_next_link(data["url"], original_url), data["offset"]
    except (ValueError, KeyError, TypeError, UnicodeError):
        raise ServiceError(
            "INVALID_CONTINUATION",
            "Continuation must match the same identity, subscription, operation and parameters.",
        ) from None


class Queries:
    def __init__(self, settings, sessions, redactor, exports):
        self.settings, self.sessions, self.redactor, self.exports = (
            settings,
            sessions,
            redactor,
            exports,
        )

    def call(self, query: Query | InlineQuery):
        if query.output == "file" and (
            not self.settings.enable_file_export or self.exports is None
        ):
            raise ServiceError(
                "INVALID_ARGUMENT",
                "File output is disabled; use inline or paginated output.",
            )
        operation = select_operation(query.service, query.operation)
        max_results = query.max_results or self.settings.query_max_results
        max_bytes = query.max_bytes or (
            self.settings.export_max_bytes
            if query.output == "file"
            else self.settings.response_max_bytes
        )
        if query.output == "file" and max_bytes > self.settings.export_max_bytes:
            raise ServiceError("INVALID_LIMIT", "File output exceeds the configured export limit.")
        if query.output != "file" and max_bytes > INLINE_CEILING:
            message = (
                "Inline responses are limited to 16 MiB; use output=file."
                if self.settings.enable_file_export
                else "Inline responses are limited to 16 MiB."
            )
            raise ServiceError("INVALID_LIMIT", message)
        with self.sessions.use(query.session_id) as session:
            original = build_url(operation, session.profile.subscription_id, query.parameters)
            metadata = session.profile.metadata() | {
                "session_id": session.session_id,
                "service": query.service,
                "operation": query.operation,
            }
            fingerprint = hashlib.sha256(
                json.dumps(
                    {
                        "identity": {
                            key: metadata[key]
                            for key in (
                                "profile",
                                "tenant_id",
                                "client_id",
                                "subscription_id",
                                "certificate_expires",
                            )
                        },
                        "url": original,
                    },
                    sort_keys=True,
                ).encode()
            ).hexdigest()
            url, offset = original, 0
            if query.continuation_token:
                url, offset = decode_token(query.continuation_token, fingerprint, original)
            if query.output == "file":
                with self.exports.write(max_bytes) as (stream, name):
                    result = self._consume(
                        session,
                        query,
                        metadata,
                        original,
                        fingerprint,
                        url,
                        offset,
                        max_results,
                        max_bytes,
                        stream,
                    )
                    size = stream.tell()
                return result | {"file": self.exports.metadata(name, size)}
            return self._consume(
                session, query, metadata, original, fingerprint, url, offset, max_results, max_bytes
            )

    def _consume(
        self,
        session,
        query,
        metadata,
        original,
        fingerprint,
        url,
        offset,
        max_results,
        max_bytes,
        stream=None,
    ):
        operation = select_operation(query.service, query.operation)
        result = {
            "query": metadata,
            "pages_returned": 0,
            "results_returned": 0,
            "complete": False,
            "continuation_token": None,
        }
        pages, written, count = [], 0, 0
        deadline = time.monotonic() + self.settings.request_timeout
        data_limit = max_bytes - min(4096, max_bytes // 4)
        visited = set()
        while url:
            if (url, offset) in visited:
                raise ServiceError("INVALID_CONTINUATION", "ARM returned a pagination loop.")
            visited.add((url, offset))
            # Token validation and every server-supplied link must stay on this exact collection.
            validate_next_link(url, original)
            page = session.client.get(url)
            next_link = page.pop("nextLink", None)
            if next_link is not None:
                if not isinstance(next_link, str) or not next_link or len(next_link) > 16384:
                    raise ServiceError(
                        "INVALID_CONTINUATION", "ARM returned an invalid pagination link."
                    )
                validate_next_link(next_link, original)
            if operation.logs:
                content = page.get("content")
                if not isinstance(content, str) or next_link:
                    raise ServiceError("INVALID_RESPONSE", "ARM returned an invalid log response.")
                # Redact before truncation so cutting through a signed URL cannot
                # leave an unrecognisable credential fragment in the returned tail.
                content = self.redactor.text(content)
                tail = query.parameters.get("tail", 40)
                lines = content.splitlines()
                selected = "\n".join(lines[-tail:]).encode()
                # Enforce both limits locally even if the upstream ignores tail.
                byte_limit = min(32768, max(0, data_limit - 1024))
                truncated = len(lines) > tail or len(selected) > byte_limit
                content = selected[-byte_limit:].decode(errors="ignore") if byte_limit else ""
                page = {
                    "content": content,
                    "log_window": {
                        "requested_lines": tail,
                        "returned_lines": len(content.splitlines()),
                        "truncated": truncated,
                    },
                }
            values = page.get("value")
            if isinstance(values, list):
                if offset > len(values):
                    raise ServiceError(
                        "INVALID_CONTINUATION", "ARM page changed; restart the query."
                    )
                selected = values[offset : offset + max_results - count]
                taken = len(selected)
                next_url, next_offset = (
                    (url, offset + taken) if offset + taken < len(values) else (next_link, 0)
                )
                page["value"] = selected
            else:
                if offset or next_link:
                    raise ServiceError("INVALID_RESPONSE", "ARM returned unsupported pagination.")
                taken, next_url, next_offset = 1, None, 0
            encoded = self.redactor.encode({"data": page}) + b"\n"
            if written + len(encoded) > data_limit:
                if not result["pages_returned"]:
                    message = (
                        "One page exceeds max_bytes. Reduce max_results, narrow the query or use file output."
                        if self.settings.enable_file_export
                        else "One page exceeds max_bytes. Reduce max_results or narrow the query."
                    )
                    raise ServiceError("RESPONSE_LIMIT", message)
                result["stop_reason"] = "RESPONSE_LIMIT"
                break
            if stream is None:
                pages.append(json.loads(encoded)["data"])
            else:
                stream.write(encoded)
            written += len(encoded)
            count += taken
            result["pages_returned"] += 1
            url, offset = next_url, next_offset
            if (
                count >= max_results
                or query.output == "paginated"
                or time.monotonic() >= deadline
                or result["pages_returned"] >= 10000
            ):
                if url:
                    result["stop_reason"] = (
                        "PAGE_BOUNDARY" if query.output == "paginated" else "QUERY_BUDGET"
                    )
                break
        result["results_returned"] = count
        result["complete"] = url is None
        if url:
            result["continuation_token"] = encode_token(fingerprint, url, offset)
        if stream is None:
            result["pages"] = pages
        return result
