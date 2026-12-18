"""Validate prior Vexcalibur OpenVEX output and compare effective assertions."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from packageurl import PackageURL

from vexcalibur.domain import VexJustification
from vexcalibur.json_boundary import StrictJsonError, strict_json_loads
from vexcalibur.limits import MAX_GENERATED_DOCUMENT_BYTES
from vexcalibur.render import VexRenderError
from vexcalibur.url_policy import reject_url_userinfo

OPENVEX_SPEC_VERSION = "0.2.0"
OPENVEX_CONTEXT = f"https://openvex.dev/ns/v{OPENVEX_SPEC_VERSION}"
_MAX_VERSION = (1 << 63) - 1  # go-vex decodes the document version into an int.
_TIMESTAMP = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]+))?"
    r"(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
# The pinned schema checker limits ucschar to the BMP and allows iprivate only in queries.
_INVALID_IRI = re.compile(
    r'[\s\x00-\x1f\x7f-\x9f<>"{}|\\^\x60\ufdd0-\ufdef\ufff0-\U0010ffff]|%(?![0-9a-fA-F]{2})'
)
_PRIVATE_IRI = re.compile(r"[\ue000-\uf8ff]")
_DOCUMENT_FIELDS = {
    "@context",
    "@id",
    "author",
    "role",
    "tooling",
    "timestamp",
    "last_updated",
    "version",
    "statements",
}
_STATEMENT_FIELDS = {
    "vulnerability",
    "products",
    "status",
    "status_notes",
    "action_statement",
    "impact_statement",
    "justification",
}


class OpenVexRenderError(VexRenderError):
    """Raised when findings cannot form a valid standalone OpenVEX document."""


def validate_iri(value: str, *, field: str) -> None:
    """Require an absolute identifier without credentials or unsafe text."""
    try:
        parsed = urlsplit(value)
        _ = parsed.port
        reject_url_userinfo(value, field_name=field)
        if (
            not parsed.scheme
            or not (parsed.netloc or parsed.path)
            or (parsed.scheme in {"http", "https"} and not parsed.hostname)
            or _INVALID_IRI.search(value)
            or _PRIVATE_IRI.search(parsed.netloc + parsed.path + parsed.fragment)
            or value.count("#") > 1
            or any(c in "[]" for c in parsed.path + parsed.query + parsed.fragment)
        ):
            raise ValueError
        value.encode("utf-8")
    except (ValueError, TypeError, AttributeError):
        raise OpenVexRenderError(
            f"OpenVEX {field} must be an absolute IRI without userinfo"
        ) from None


def _text(data: dict[str, Any], field: str) -> str:
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError
    value.encode("utf-8")
    return value


def _date(value: str) -> tuple[datetime, str]:
    match = _TIMESTAMP.fullmatch(value)
    if not match:
        raise ValueError
    # Compare subsecond digits separately so datetime cannot truncate a later revision.
    seconds, fraction, offset = match.groups("")
    return datetime.fromisoformat(seconds + offset.replace("Z", "+00:00")), fraction.rstrip("0")


def _validate_statement(statement: dict[str, Any]) -> str:
    if not isinstance(statement, dict) or statement.keys() - _STATEMENT_FIELDS:
        raise ValueError
    vulnerability = statement.get("vulnerability")
    if not isinstance(vulnerability, dict) or vulnerability.keys() - {"name", "@id", "description"}:
        raise ValueError
    if "@id" in vulnerability:
        validate_iri(_text(vulnerability, "@id"), field="vulnerability @id")
    if "description" in vulnerability:
        _text(vulnerability, "description")
    for key in statement.keys() - {"products", "vulnerability"}:
        _text(statement, key)
    status = _text(statement, "status")
    if status not in {"fixed", "affected", "not_affected", "under_investigation"}:
        raise ValueError
    if (status == "affected") != ("action_statement" in statement):
        raise ValueError
    if (status == "not_affected") != bool({"impact_statement", "justification"} & statement.keys()):
        raise ValueError
    if "justification" in statement:
        VexJustification(statement["justification"])
    return _text(vulnerability, "name")


_AssertionGroups = frozenset[tuple[str, frozenset[str]]]


def _assertions(statements: list[dict[str, Any]]) -> _AssertionGroups:
    """Compare product membership independently of order and statement grouping."""
    if not isinstance(statements, list) or not statements:
        raise ValueError
    seen: set[tuple[str, str]] = set()
    assertions: dict[str, set[str]] = {}
    for statement in statements:
        name = _validate_statement(statement)
        products = statement.get("products")
        if not isinstance(products, list) or not products:
            raise ValueError
        # Serialize once per group, not once per product in a large group.
        content = json.dumps(
            {k: v for k, v in statement.items() if k != "products"}, sort_keys=True
        )
        members = assertions.setdefault(content, set())
        for product in products:
            if not isinstance(product, dict):
                raise ValueError
            purl = _text(product, "@id")
            if product != {"@id": purl, "identifiers": {"purl": purl}}:
                raise ValueError
            parsed = PackageURL.from_string(purl)
            if not parsed.version or parsed.to_string() != purl or (name, purl) in seen:
                raise ValueError
            seen.add((name, purl))
            members.add(purl)
    return frozenset((key, frozenset(values)) for key, values in assertions.items())


@dataclass(frozen=True)
class PreviousOpenVex:
    """Identity and revision state retained from one validated previous document."""

    document_id: str
    timestamp: str
    last_updated: str | None
    version: int
    author: str
    role: str | None
    tooling: str | None
    assertions: _AssertionGroups

    @classmethod
    def parse(cls, previous: str) -> PreviousOpenVex:
        """Accept the standalone product profile, including older name-only vulnerabilities."""
        try:
            if not isinstance(previous, str) or len(previous) > MAX_GENERATED_DOCUMENT_BYTES:
                raise ValueError
            raw = previous.encode("utf-8")
            if len(raw) > MAX_GENERATED_DOCUMENT_BYTES:
                raise ValueError
            data = strict_json_loads(raw)
            if not isinstance(data, dict) or data.keys() - _DOCUMENT_FIELDS:
                raise ValueError
            if data.get("@context") != OPENVEX_CONTEXT:
                raise ValueError
            document_id = _text(data, "@id")
            validate_iri(document_id, field="previous @id")
            version = data.get("version")
            if type(version) is not int or not 1 <= version <= _MAX_VERSION:
                raise ValueError
            timestamp = _text(data, "timestamp")
            issued = _date(timestamp)
            updated = _text(data, "last_updated") if "last_updated" in data else None
            if updated is not None and _date(updated) < issued:
                raise ValueError
            return cls(
                document_id=document_id,
                timestamp=timestamp,
                last_updated=updated,
                version=version,
                author=_text(data, "author"),
                role=_text(data, "role") if "role" in data else None,
                tooling=_text(data, "tooling") if "tooling" in data else None,
                assertions=_assertions(data["statements"]),
            )
        except StrictJsonError as exc:
            raise OpenVexRenderError(f"Invalid previous OpenVEX JSON: {exc}") from exc
        except (ValueError, KeyError, OverflowError):
            raise OpenVexRenderError("Invalid or unsupported previous OpenVEX document") from None

    def revise(self, document: dict[str, Any]) -> None:
        """Keep the issue date and advance the version only for a substantive change."""
        try:
            current = _assertions(document["statements"])
        except (ValueError, KeyError, OverflowError):
            raise OpenVexRenderError("Invalid current OpenVEX statements") from None
        changed = (
            self.author != document["author"]
            or self.role != document.get("role")
            or self.tooling != document["tooling"]
            or self.assertions != current
        )
        updated = self.last_updated
        if changed:
            if self.version == _MAX_VERSION:
                raise OpenVexRenderError("Previous OpenVEX version cannot be incremented")
            updated = document["timestamp"]
            if _date(updated) < _date(self.last_updated or self.timestamp):
                raise OpenVexRenderError("OpenVEX revision predates the previous document")
        document["@id"] = self.document_id
        document["timestamp"] = self.timestamp
        document["version"] = self.version + int(changed)
        if updated is not None:
            document["last_updated"] = updated
