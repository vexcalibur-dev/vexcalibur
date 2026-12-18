"""Compare normalized scan pairs with a local snapshot of reviewed decisions."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import date
from enum import Enum
from pathlib import Path

from packageurl import PackageURL

from vexcalibur.domain import VexAnalysisState
from vexcalibur.triage import (
    ReconciliationError,
    ReviewedDecision,
    advisory_id,
    canonical_purl,
    load_decisions,
)

__all__ = [
    "MatchOutcome",
    "ReconciledMatch",
    "ReconciliationError",
    "ReconciliationResult",
    "ReviewedDecision",
    "ScanCoverage",
    "reconcile_matches",
]

MAX_PAIRS = 100_000
MAX_PAIR_BYTES = 25 * 1024 * 1024
MAX_COMPARISONS = 100_000

_Pair = tuple[str, str]
_PackageKey = tuple[str, str, str | None, str, str | None]


class ScanCoverage(str, Enum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    UNKNOWN = "unknown"


class MatchOutcome(str, Enum):
    NEW = "new"
    REVIEWED = "reviewed"
    EXPIRED = "expired"
    AMBIGUOUS = "ambiguous"
    IN_TRIAGE = "in_triage"


@dataclass(frozen=True)
class ReconciledMatch:
    """Only a reviewed pair has an applied decision and analysis state."""

    advisory_id: str
    purl: str
    outcome: MatchOutcome
    candidate_ids: tuple[str, ...] = ()
    overridden_ids: tuple[str, ...] = ()
    applied_id: str | None = None
    analysis_state: VexAnalysisState | None = None


@dataclass(frozen=True)
class ReconciliationResult:
    """A comparison on a particular date, including all original decision evidence."""

    as_of: date
    coverage: ScanCoverage
    matches: tuple[ReconciledMatch, ...]
    decisions: tuple[ReviewedDecision, ...]
    unmatched_decisions: tuple[str, ...]

    @property
    def review_count(self) -> int:
        return sum(match.outcome is not MatchOutcome.REVIEWED for match in self.matches)

    @property
    def needs_review(self) -> bool:
        """Incomplete coverage blocks clearance even with no observed matches."""
        return self.coverage is not ScanCoverage.COMPLETE or self.review_count > 0

    @property
    def reviewed_by_state(self) -> dict[str, int]:
        return dict(Counter(m.analysis_state.value for m in self.matches if m.analysis_state))

    def to_json(self) -> str:
        """Serialize references by decision ID so broad reviews don't duplicate evidence."""
        return json.dumps(
            {
                "as_of": self.as_of.isoformat(),
                "coverage": self.coverage,
                "needs_review": self.needs_review,
                "review_count": self.review_count,
                "reviewed_by_state": self.reviewed_by_state,
                "matches": [asdict(match) for match in self.matches],
                "decisions": [
                    decision.model_dump(mode="json", exclude_unset=True)
                    for decision in self.decisions
                ],
                "unmatched_decisions": self.unmatched_decisions,
            },
            sort_keys=True,
            indent=2,
        )

    def summary(self) -> str:
        """Summarize observed work separately from coverage and known impact."""
        counts = Counter(m.outcome for m in self.matches)
        lines = [f"Scan coverage: {self.coverage.value}"]
        if self.coverage is not ScanCoverage.COMPLETE:
            lines.append("Cannot clear review: scan coverage is not complete.")
        lines.append(f"Observed pairs: {len(self.matches)}")
        lines.append(f"Need review: {self.review_count}")
        for outcome in MatchOutcome:
            if outcome is not MatchOutcome.REVIEWED and counts[outcome]:
                lines.append(f"  {outcome.value}: {counts[outcome]}")
        lines.append(f"Reviewed: {counts[MatchOutcome.REVIEWED]}")
        for state, count in sorted(self.reviewed_by_state.items()):
            lines.append(f"  {state}: {count}")
        lines.append(f"Decisions without an observed match: {len(self.unmatched_decisions)}")
        return "\n".join(lines)


def _package_key(identifier: str, purl: PackageURL) -> _PackageKey:
    return identifier, purl.type, purl.namespace, purl.name, purl.subpath


def _index_pairs(matches: tuple[_Pair, ...]) -> dict[_Pair, PackageURL]:
    if not isinstance(matches, tuple) or len(matches) > MAX_PAIRS:
        raise ReconciliationError(f"expected a tuple of at most {MAX_PAIRS} scan pairs")
    pairs: dict[_Pair, PackageURL] = {}
    size = 0
    for index, pair in enumerate(matches):
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise ReconciliationError(f"Invalid scan pair at index {index}")
        try:
            identifier = advisory_id(pair[0])
            purl = canonical_purl(pair[1])
            if not purl.version:
                raise ValueError("expected a versioned package URL")
        except ValueError as exc:
            raise ReconciliationError(f"Invalid scan pair at index {index}: {exc}") from exc
        size += len(identifier.encode()) + len(pair[1].encode())
        if size > MAX_PAIR_BYTES:
            raise ReconciliationError(f"Scan pairs exceed {MAX_PAIR_BYTES} bytes")
        pairs[pair] = purl
    return pairs


def _resolve(
    pair: _Pair,
    exact: list[ReviewedDecision],
    broad: list[ReviewedDecision],
    as_of: date,
) -> ReconciledMatch:
    # As with local findings, exact scope wins before looking at the review itself.
    candidates = exact or broad
    if not candidates:
        return ReconciledMatch(*pair, MatchOutcome.NEW)
    ids = tuple(d.decision_id for d in candidates)
    overridden = tuple(d.decision_id for d in broad) if exact else ()
    if len(candidates) > 1:
        return ReconciledMatch(*pair, MatchOutcome.AMBIGUOUS, ids, overridden)
    decision = candidates[0]
    if decision.expires is not None and decision.expires <= as_of:
        return ReconciledMatch(*pair, MatchOutcome.EXPIRED, ids, overridden)
    if decision.analysis_state is VexAnalysisState.IN_TRIAGE:
        return ReconciledMatch(*pair, MatchOutcome.IN_TRIAGE, ids, overridden)
    return ReconciledMatch(
        *pair, MatchOutcome.REVIEWED, ids, overridden, decision.decision_id, decision.analysis_state
    )


def reconcile_matches(
    matches: tuple[_Pair, ...],
    *,
    triage_path: Path,
    coverage: ScanCoverage,
    as_of: date,
) -> ReconciliationResult:
    """Account once for each distinct (advisory ID, canonical versioned PURL) pair.

    Raises:
        ReconciliationError: Invalid scan input, unreadable or invalid triage file,
            or a resource limit exceeded. Partial coverage instead returns a result
            that cannot clear review.
    """
    if not isinstance(coverage, ScanCoverage) or type(as_of) is not date:
        raise ReconciliationError("expected explicit ScanCoverage and as_of date")
    pairs = _index_pairs(matches)
    decisions = load_decisions(triage_path)
    packages: dict[_PackageKey, list[_Pair]] = defaultdict(list)
    for pair, candidate in pairs.items():
        packages[_package_key(pair[0], candidate)].append(pair)

    exact: dict[_Pair, list[ReviewedDecision]] = defaultdict(list)
    broad: dict[_Pair, list[ReviewedDecision]] = defaultdict(list)
    unmatched: list[str] = []
    comparisons = 0
    for decision in decisions:
        matched = False
        if decision.allow_broad:
            selector = canonical_purl(decision.purl)
            candidates = packages.get(_package_key(decision.advisory_id, selector), [])
            comparisons += len(candidates)
            if comparisons > MAX_COMPARISONS:
                raise ReconciliationError(f"Exceeded {MAX_COMPARISONS} candidate comparisons")
            versions = frozenset(decision.versions)
            for pair in candidates:
                candidate = pairs[pair]
                if versions and candidate.version not in versions:
                    continue
                if selector.qualifiers.items() <= candidate.qualifiers.items():
                    broad[pair].append(decision)
                    matched = True
        else:
            key = (decision.advisory_id, decision.purl)
            if key in pairs:
                exact[key].append(decision)
                matched = True
        if not matched:
            unmatched.append(decision.decision_id)

    resolved = tuple(
        _resolve(pair, exact.get(pair, []), broad.get(pair, []), as_of) for pair in sorted(pairs)
    )
    return ReconciliationResult(as_of, coverage, resolved, decisions, tuple(unmatched))
