"""Shared URL boundary validation helpers."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from urllib.parse import ParseResult, SplitResult, urlparse


class BaseUrlValidationError(ValueError):
    """Raised when a user-provided service base URL is unsafe or malformed."""


class UrlUserinfoError(ValueError):
    """Raised when a URL authority contains user credentials."""


@dataclass(frozen=True)
class ValidatedBaseUrl:
    """A normalized base URL and its parsed representation."""

    value: str
    parsed: ParseResult


def validate_base_url(
    value: str,
    *,
    option_name: str,
    allowed_schemes: Collection[str],
    scheme_message: str,
) -> ValidatedBaseUrl:
    """Normalize and validate a service base URL."""
    normalized = value.strip().rstrip("/")
    try:
        parsed = urlparse(normalized)
        hostname = parsed.hostname
    except ValueError as exc:
        raise BaseUrlValidationError(scheme_message) from exc

    if parsed.scheme not in allowed_schemes or hostname is None:
        raise BaseUrlValidationError(scheme_message)

    try:
        _ = parsed.port
    except ValueError as exc:
        msg = f"{option_name} port is invalid"
        raise BaseUrlValidationError(msg) from exc

    if parsed.username is not None or parsed.password is not None:
        msg = f"{option_name} must not include userinfo"
        raise BaseUrlValidationError(msg)

    if parsed.params or parsed.query or parsed.fragment:
        msg = f"{option_name} must not include params, query, or fragment"
        raise BaseUrlValidationError(msg)

    return ValidatedBaseUrl(value=normalized, parsed=parsed)


def source_url_identity(parts: SplitResult) -> str:
    """Compare source URLs without host case or trailing path slashes."""
    return parts._replace(netloc=parts.netloc.lower(), path=parts.path.rstrip("/")).geturl()


def reject_url_userinfo(value: str, *, field_name: str) -> None:
    """Reject URL userinfo without including its value in an error."""
    try:
        parsed = urlparse(value)
        username = parsed.username
        password = parsed.password
    except ValueError:
        if _authority_contains_userinfo(value):
            msg = f"{field_name} must not include userinfo"
            raise UrlUserinfoError(msg) from None
        # The owning boundary reports other malformed URLs according to its format.
        return
    if username is not None or password is not None:
        msg = f"{field_name} must not include userinfo"
        raise UrlUserinfoError(msg)


def _authority_contains_userinfo(value: str) -> bool:
    _, scheme_separator, remainder = value.partition("://")
    if not scheme_separator:
        if not value.startswith("//"):
            return False
        remainder = value[2:]
    authority = remainder
    for delimiter in "/?#":
        authority = authority.partition(delimiter)[0]
    return "@" in authority
