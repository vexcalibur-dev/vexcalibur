"""Read reviewed decisions without interpreting them as new findings."""

from __future__ import annotations

import unicodedata
from datetime import date
from pathlib import Path

from packageurl import PackageURL
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    ValidationError,
    field_validator,
    model_validator,
)

from vexcalibur.domain import VexAnalysisState, VexJustification
from vexcalibur.input_file import read_bounded_regular_file
from vexcalibur.json_boundary import strict_json_loads

MAX_TRIAGE_BYTES = 5 * 1024 * 1024
MAX_DECISIONS = 10_000
MAX_VERSIONS = 1_000


class ReconciliationError(ValueError):
    """An input is invalid or exceeds a reconciliation limit."""


def _text(value: object) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or not value.isprintable():
        raise ValueError("expected nonempty printable text without surrounding whitespace")
    return value


def advisory_id(value: object) -> str:
    text = _text(value)
    if len(text) > 1024 or not unicodedata.is_normalized("NFC", text):
        raise ValueError("expected an NFC advisory ID of at most 1024 characters")
    return text


def canonical_purl(value: object) -> PackageURL:
    text = _text(value)
    if len(text) > 65536:
        raise ValueError("package URL exceeds 65536 characters")
    message = "expected a canonical package URL"
    try:
        purl = PackageURL.from_string(text)
        # Don't let normalization silently discard a version, qualifier or subpath.
        parts = (purl.namespace, purl.name, purl.version, purl.subpath, *purl.qualifiers.values())
        if purl.to_string() == text and all(part is None or part.isprintable() for part in parts):
            return purl
    except ValueError:
        raise ValueError(message) from None
    raise ValueError(message)


class ReviewedDecision(BaseModel):
    """One independently attributable review, never a default for an advisory."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    decision_id: str = Field(max_length=128)
    advisory_id: str
    purl: str
    analysis_state: VexAnalysisState
    source: str
    justification: VexJustification | None = None
    expires: date | None = None
    allow_broad: StrictBool = False
    versions: tuple[str, ...] = Field(default=(), min_length=1, max_length=MAX_VERSIONS)

    @field_validator("decision_id", "source", "justification", mode="before")
    @classmethod
    def _require_text(cls, value: object) -> str:
        return _text(value)

    @field_validator("advisory_id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return advisory_id(value)

    @field_validator("versions")
    @classmethod
    def _validate_versions(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len({_text(value) for value in values}) != len(values):
            raise ValueError("versions must be distinct")
        return values

    @field_validator("expires", mode="before")
    @classmethod
    def _expiry(cls, value: object) -> date:
        if type(value) is date:
            return value
        day = date.fromisoformat(_text(value))
        if day.isoformat() != value:
            raise ValueError("expected YYYY-MM-DD")
        return day

    @model_validator(mode="after")
    def _check_scope_and_evidence(self) -> ReviewedDecision:
        broad = canonical_purl(self.purl).version is None
        if broad != self.allow_broad or (not broad and self.versions):
            raise ValueError("only versionless URLs require allow_broad=true and accept versions")
        negative = self.analysis_state is VexAnalysisState.NOT_AFFECTED
        if negative != (self.justification is not None):
            raise ValueError("justification is required for and limited to not_affected")
        return self


def load_decisions(path: Path) -> tuple[ReviewedDecision, ...]:
    """Validate every decision, including ones that no current pair can match."""
    try:
        content = read_bounded_regular_file(
            path, max_bytes=MAX_TRIAGE_BYTES, description=f"triage file {path}"
        )
        document = strict_json_loads(content)
    except ValueError as exc:
        raise ReconciliationError(str(exc)) from None
    if not isinstance(document, dict) or document.keys() != {"decisions"}:
        raise ReconciliationError("expected a JSON object containing only decisions")
    rows = document["decisions"]
    if not isinstance(rows, list) or len(rows) > MAX_DECISIONS:
        raise ReconciliationError(f"decisions must be an array of at most {MAX_DECISIONS} items")
    decisions: dict[str, ReviewedDecision] = {}
    for index, row in enumerate(rows):
        # Bound validation diagnostics even when every key is unexpected.
        if not isinstance(row, dict) or not row.keys() <= ReviewedDecision.model_fields.keys():
            raise ReconciliationError(f"Invalid decisions.{index}: expected known fields only")
        try:
            decision = ReviewedDecision.model_validate(row)
        except ValidationError as exc:
            error = exc.errors(include_input=False)[0]
            location = ".".join(str(part) for part in ("decisions", index, *error["loc"]))
            raise ReconciliationError(f"Invalid {location}: {error['type']}") from None
        if decision.decision_id in decisions:
            raise ReconciliationError(f"Duplicate decision_id at decisions.{index}")
        decisions[decision.decision_id] = decision
    return tuple(decisions[key] for key in sorted(decisions))
