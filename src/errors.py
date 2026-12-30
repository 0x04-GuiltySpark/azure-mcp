"""Explain Azure failures without repeating response bodies, URLs or credentials."""

import json
import math
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

import httpx
from azure.core.exceptions import ServiceRequestError, ServiceResponseError

from src.configuration import ServiceError

ENTRA_FAILURES = {
    "AADSTS700016": "The application was not found in this tenant. Check the client and tenant IDs.",
    "AADSTS700027": "The certificate is not registered on the application, or has expired. Upload its public certificate in Entra.",
    "AADSTS90002": "The tenant was not found. Check the tenant ID.",
    "AADSTS7000112": "The application is disabled in Entra.",
}
ENTRA_RATE_LIMITS = {"AADSTS50196", "AADSTS90055"}
ARM_FAILURES = {
    400: "Azure rejected the request as invalid. Check the parameters against azure_list_operations.",
    401: "Azure did not accept the sign-in token. Close this session and open the profile again.",
    403: "The profile's application is not allowed to do this. Ask an administrator to grant the operation's required_permission, shown by azure_list_operations.",
    404: "Azure could not find this resource. Check the resource group, name and subscription.",
}


def retry_after(headers) -> int | None:
    """Return the seconds a provider asked callers to wait, sent as a number or a date."""
    value = (headers.get("retry-after") or "").strip()
    if re.fullmatch(r"[0-9]{1,6}", value):
        return int(value)
    try:
        return max(0, math.ceil((parsedate_to_datetime(value) - datetime.now(UTC)).total_seconds()))
    except (ValueError, TypeError):
        return None


def wait_advice(seconds: int | None) -> str:
    if seconds is None:
        return "Wait at least a minute before sending more requests, and longer if this repeats."
    return f"Wait at least {seconds} seconds before sending more requests."


def arm_failure(response: httpx.Response, body: bytes) -> ServiceError:
    status = response.status_code
    details = {"http_status": status, "request_id": response.headers.get("x-ms-request-id")}
    try:
        code = json.loads(body)["error"]["code"]
        # Only a plain identifier is repeated; Azure's message can contain private details.
        if re.fullmatch(r"[A-Za-z0-9_.]{1,100}", code):
            details["azure_code"] = code
    except (ValueError, TypeError, KeyError, RecursionError):
        pass
    seconds = retry_after(response.headers)
    if seconds is not None:
        details["retry_after_seconds"] = seconds
    if status == 429:
        return ServiceError(
            "RATE_LIMITED",
            f"Azure is limiting requests and refused this one. {wait_advice(seconds)}",
            **details,
        )
    if status >= 500:
        message = f"Azure had a problem handling this request. {wait_advice(seconds)}"
    else:
        message = ARM_FAILURES.get(status, f"Azure refused the request with HTTP status {status}.")
    return ServiceError("AZURE_ERROR", message, **details)


def sign_in_failure(error: Exception) -> ServiceError:
    if isinstance(error.__cause__ or error, ServiceRequestError | ServiceResponseError):
        return ServiceError(
            "AZURE_NETWORK_ERROR",
            "Microsoft Entra could not be reached to sign in. Check outbound HTTPS access to login.microsoftonline.com.",
        )
    match = re.search(r"\bAADSTS[0-9]{4,8}\b", str(error))
    code = match[0] if match else None
    details = {"entra_code": code} if code else {}
    if code in ENTRA_RATE_LIMITS:
        return ServiceError(
            "RATE_LIMITED",
            f"Microsoft Entra is limiting sign-in requests. {wait_advice(None)}",
            **details,
        )
    reason = ENTRA_FAILURES.get(
        code,
        "Check the tenant and client IDs, and that the public certificate is uploaded to the application.",
    )
    return ServiceError(
        "AUTHENTICATION_ERROR",
        f"Microsoft Entra did not accept this certificate. {reason}",
        **details,
    )


def network_failure(error: httpx.TransportError, timeout: float) -> dict:
    if isinstance(error, httpx.TimeoutException):
        message = (
            f"Azure did not respond within {timeout:g} seconds. Try again, or narrow the query."
        )
    else:
        message = "Azure could not be reached. Check outbound HTTPS access to management.azure.com."
    return {"code": "AZURE_NETWORK_ERROR", "message": f"{message} It was not retried."}
