"""Offline review snapshots and reconciliation policy."""

from __future__ import annotations

import json
import runpy
import traceback
from datetime import date, datetime
from pathlib import Path

import pytest

from vexcalibur import reconciliation, triage
from vexcalibur.domain import VexJustification
from vexcalibur.reconciliation import (
    MatchOutcome,
    ReconciliationError,
    ScanCoverage,
    reconcile_matches,
)

DAY = date(2026, 4, 1)
PAIR = ("ADV-1", "pkg:generic/demo@1")
EXACT = {
    "decision_id": "review-1",
    "advisory_id": PAIR[0],
    "purl": PAIR[1],
    "analysis_state": "exploitable",
    "source": "Review team, ticket 41",
}
BROAD = {
    **EXACT,
    "decision_id": "review-2",
    "purl": "pkg:generic/demo",
    "allow_broad": True,
    "analysis_state": "not_affected",
    "justification": "vulnerable_code_not_present",
}


def _write(path: Path, *rows: dict[str, object]) -> Path:
    path.write_text(json.dumps({"decisions": rows}), encoding="utf-8")
    return path


def _compare(path: Path, *pairs: tuple[str, str]):
    return reconcile_matches(pairs, triage_path=path, coverage=ScanCoverage.COMPLETE, as_of=DAY)


def test_two_releases(tmp_path: Path) -> None:
    reference = Path(__file__).parents[1] / "docs/reference/triage.md"
    example = reference.read_text(encoding="utf-8").split("```json\n")[1].split("```")[0]
    path = tmp_path / "triage.json"
    path.write_text(example, encoding="utf-8")
    before = path.read_bytes()
    second = ("ADV-1", "pkg:generic/demo@2")
    first = _compare(path, second, PAIR, PAIR)
    assert not first.needs_review
    assert first.reviewed_by_state == {"exploitable": 1, "not_affected": 1}
    assert first.matches[0].applied_id == "review-1"
    assert first.matches[1].applied_id == "review-2"
    assert first.decisions[1].justification is VexJustification.VULNERABLE_CODE_NOT_PRESENT
    assert first.unmatched_decisions == ()
    assert "exploitable: 1" in first.summary()

    fourth = ("ADV-1", "pkg:generic/demo@4")
    other = ("ADV-2", second[1])
    next_release = _compare(path, fourth, other, second)
    assert next_release.review_count == 2
    assert next_release.needs_review
    assert next_release.unmatched_decisions == ("review-1",)
    assert [m.outcome for m in next_release.matches] == [
        MatchOutcome.REVIEWED,
        MatchOutcome.NEW,
        MatchOutcome.NEW,
    ]
    assert "new: 2" in next_release.summary()
    assert path.read_bytes() == before
    report = json.loads(next_release.to_json())
    assert report["as_of"] == "2026-04-01"
    assert report["coverage"] == "complete"
    assert report["matches"][1]["analysis_state"] is None
    assert report["matches"][2]["applied_id"] is None
    assert report["decisions"] == json.loads(before)["decisions"]
    assert report["unmatched_decisions"] == ["review-1"]
    reordered = _write(path, *reversed(report["decisions"]))
    assert _compare(reordered, other, second, fourth).to_json() == next_release.to_json()


def test_exact_and_broad_reviews_require_disambiguation(tmp_path: Path) -> None:
    path = _write(tmp_path / "reviews", BROAD, EXACT, {**BROAD, "decision_id": "review-3"})
    result = _compare(path, PAIR, ("ADV-1", "pkg:generic/demo@2"))
    exact, tied = result.matches
    assert exact.outcome is MatchOutcome.AMBIGUOUS
    assert exact.candidate_ids == ("review-1", "review-2", "review-3")
    assert tied.outcome is MatchOutcome.AMBIGUOUS
    assert tied.candidate_ids == ("review-2", "review-3")
    assert tied.applied_id is tied.analysis_state is None
    assert result.unmatched_decisions == ()
    assert result.review_count == 2


@pytest.mark.parametrize(
    ("change", "outcome"),
    [
        ({"expires": "2026-03-31"}, MatchOutcome.EXPIRED),
        ({"expires": "2026-04-01"}, MatchOutcome.EXPIRED),
        ({"expires": "2026-04-02"}, MatchOutcome.REVIEWED),
        ({"analysis_state": "in_triage"}, MatchOutcome.IN_TRIAGE),
    ],
)
def test_exact_decision_lifecycle(tmp_path: Path, change, outcome) -> None:
    path = _write(tmp_path / "reviews", {**EXACT, **change})
    result = _compare(path, PAIR)
    (match,) = result.matches
    assert match.outcome is outcome
    assert result.unmatched_decisions == ()
    if outcome is MatchOutcome.REVIEWED:
        assert match.applied_id == "review-1"
    else:
        assert result.needs_review
        assert match.applied_id is match.analysis_state is None
        assert result.reviewed_by_state == {}


def test_exact_negative_cannot_hide_broad_affected(tmp_path: Path) -> None:
    negative = {**BROAD, "purl": PAIR[1], "allow_broad": False}
    affected = {**EXACT, "purl": BROAD["purl"], "allow_broad": True}
    result = _compare(_write(tmp_path / "reviews", negative, affected), PAIR)
    assert result.needs_review
    assert result.matches[0].outcome is MatchOutcome.AMBIGUOUS
    assert result.matches[0].candidate_ids == ("review-1", "review-2")


def test_conflicting_exact_reviews_do_not_choose_by_expiry(tmp_path: Path) -> None:
    other = {**EXACT, "decision_id": "other", "analysis_state": "resolved", "expires": "2025-01-01"}
    result = _compare(_write(tmp_path / "reviews", EXACT, other), PAIR)
    (match,) = result.matches
    assert match.outcome is MatchOutcome.AMBIGUOUS
    assert match.candidate_ids == ("other", "review-1")
    assert match.applied_id is match.analysis_state is None
    assert result.needs_review


def test_qualifier_subset_subpath_and_literal_versions(tmp_path: Path) -> None:
    selector = "pkg:deb/debian/demo?arch=amd64#src"
    broad = {**BROAD, "purl": selector, "versions": ["1+3", "2.*"]}
    exact = {**EXACT, "purl": "pkg:deb/debian/demo@1%2B3?arch=amd64#src"}
    path = _write(tmp_path / "reviews", broad, exact)
    url = "pkg:deb/debian/demo@1%2B3?arch=amd64&distro=sid#src"
    result = _compare(
        path,
        *(
            ("ADV-1", purl)
            for purl in (
                url,
                url.replace("amd64", "arm64"),
                url.replace("#src", ""),
                url.replace("debian", "ubuntu"),
                url.replace("1%2B3", "2.1"),
            )
        ),
    )
    assert result.review_count == 4
    assert result.unmatched_decisions == ("review-1",)
    assert [m.purl for m in result.matches if m.applied_id == "review-2"] == [url]


def test_ci_example_reports_both_counts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    script = Path(__file__).resolve().parents[1] / "docs/examples/review_policy.py"
    policy = runpy.run_path(str(script))["policy"]
    path = _write(tmp_path / "reviews", EXACT)
    assert policy(_compare(path, PAIR, ("ADV-2", PAIR[1]))) == 2
    assert "Pending: 1, exploitable: 1" in capsys.readouterr().out
    assert policy(_compare(path, PAIR)) == 3
    assert policy(_compare(path)) == 0
    partial = reconcile_matches(
        (PAIR,), triage_path=path, coverage=ScanCoverage.INCOMPLETE, as_of=DAY
    )
    assert policy(partial) == 1


def test_decision_date_round_trip(tmp_path: Path) -> None:
    path = _write(tmp_path / "reviews", {**EXACT, "expires": "2026-05-01"})
    decision = _compare(path, PAIR).decisions[0]
    assert decision.expires == date(2026, 5, 1)
    assert triage.ReviewedDecision(**decision.model_dump(exclude_unset=True)) == decision


@pytest.mark.parametrize("coverage", [ScanCoverage.INCOMPLETE, ScanCoverage.UNKNOWN])
def test_reviewed_matches_cannot_clear_partial_scan(tmp_path: Path, coverage) -> None:
    result = reconcile_matches(
        (PAIR,), triage_path=_write(tmp_path / "reviews", EXACT), coverage=coverage, as_of=DAY
    )
    assert result.review_count == 0
    assert result.needs_review
    assert result.reviewed_by_state == {"exploitable": 1}


@pytest.mark.parametrize("coverage", [ScanCoverage.INCOMPLETE, ScanCoverage.UNKNOWN])
def test_empty_scan_cannot_clear_review_without_coverage(tmp_path: Path, coverage) -> None:
    result = reconcile_matches(
        (), triage_path=_write(tmp_path / "reviews", EXACT), coverage=coverage, as_of=DAY
    )
    assert result.coverage is coverage
    assert result.needs_review
    assert result.unmatched_decisions == ("review-1",)
    assert "Cannot clear review" in result.summary()
    assert json.loads(result.to_json())["needs_review"] is True


@pytest.mark.parametrize(
    "pairs",
    [
        [PAIR],
        (list(PAIR),),
        (("ADV-1",),),
        ((42, PAIR[1]),),
        (("a" * 1025, PAIR[1]),),
        (("a\u0301", PAIR[1]),),
        (("ADV-1", None),),
        (("ADV-1", "pkg:generic/demo"),),
        (("ADV-1", "pkg:generic/demo@1%00"),),
        (("ADV-1", "pkg:generic/demo@" + "1" * 65536),),
    ],
)
def test_invalid_pairs(tmp_path: Path, pairs) -> None:
    with pytest.raises(ReconciliationError, match="scan pair"):
        reconcile_matches(
            pairs,
            triage_path=_write(tmp_path / "reviews"),
            coverage=ScanCoverage.COMPLETE,
            as_of=DAY,
        )


@pytest.mark.parametrize(
    ("coverage", "day"), [("complete", DAY), (ScanCoverage.COMPLETE, datetime(2026, 4, 1))]
)
def test_explicit_context(tmp_path: Path, coverage, day) -> None:
    with pytest.raises(ReconciliationError, match="ScanCoverage"):
        reconcile_matches((), triage_path=tmp_path, coverage=coverage, as_of=day)


@pytest.mark.parametrize(
    "row",
    [
        {**EXACT, "decision_id": ""},
        {**EXACT, "advisory_id": " ADV-1"},
        {**EXACT, "source": "\t"},
        {**EXACT, "source": None},
        {**EXACT, "source": "\ud800"},
        {**EXACT, "analysis_state": "unknown"},
        {**EXACT, "analysis_state": "not_affected"},
        {**EXACT, "justification": "component_not_present"},
        {**EXACT, "justification": None},
        {**EXACT, "expires": None},
        {**EXACT, "expires": "2026-02-29"},
        {**EXACT, "expires": "20260401"},
        {**EXACT, "expires": 0},
        {**EXACT, "allow_broad": True},
        {**EXACT, "versions": ["1"]},
        {**EXACT, "purl": "pkg:generic/demo"},
        {**EXACT, "component_ref": "ref"},
        {**BROAD, "justification": "looks good"},
        {**BROAD, "allow_broad": 1},
        {**BROAD, "allow_broad": "true"},
        {**BROAD, "versions": []},
        {**BROAD, "versions": ["2", "2"]},
        {**BROAD, "versions": [" "]},
        {**BROAD, "versions": [2]},
        {**BROAD, "versions": ">=2"},
        {**BROAD, "versions": [str(i) for i in range(triage.MAX_VERSIONS + 1)]},
        {**BROAD, "purl": "invalid"},
        {**BROAD, "purl": "pkg:generic/demo@"},
        {**BROAD, "purl": "pkg:generic/demo@%20"},
        {**BROAD, "purl": "pkg:generic/demo?arch="},
        {**BROAD, "purl": "pkg:generic/demo?arch=a&arch=b"},
        {**BROAD, "purl": "pkg:generic/demo#.."},
        *({k: v for k, v in EXACT.items() if k != field} for field in EXACT),
    ],
)
def test_invalid_decision_rejected_even_without_pairs(tmp_path: Path, row) -> None:
    with pytest.raises(ReconciliationError, match=r"decisions\.0"):
        _compare(_write(tmp_path / "reviews", row))


def test_invalid_decision_keeps_values_out_of_tracebacks(tmp_path: Path) -> None:
    private = "internal-review-123"
    path = _write(tmp_path / "triage.json", {**EXACT, "expires": private})
    with pytest.raises(ReconciliationError, match=r"decisions\.0\.expires") as error:
        _compare(path, PAIR)
    assert private not in "".join(traceback.format_exception(error.value))


@pytest.mark.parametrize(
    "data",
    [
        b"\xff",
        b'{"decisions": [NaN]}',
        b'{"decisions": [{"purl":"x","purl":"y"}]}',
        b'{"decisions": [], "extra": true}',
        b'{"decisions": {}}',
        b"[]",
        b"[" * 101 + b"]" * 101,
    ],
)
def test_invalid_document(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "reviews"
    path.write_bytes(data)
    with pytest.raises(ReconciliationError):
        _compare(path)


def test_unique_references_and_bounded_input(tmp_path: Path, monkeypatch) -> None:
    with pytest.raises(ReconciliationError, match="regular file"):
        _compare(tmp_path)
    path = _write(tmp_path / "reviews", EXACT, EXACT)
    with pytest.raises(ReconciliationError, match="Duplicate decision_id"):
        _compare(path)
    monkeypatch.setattr(triage, "MAX_DECISIONS", 1)
    with pytest.raises(ReconciliationError, match="at most 1"):
        _compare(path)
    monkeypatch.setattr(triage, "MAX_TRIAGE_BYTES", path.stat().st_size - 1)
    with pytest.raises(ReconciliationError, match="byte limit"):
        _compare(path)


def test_bounds_before_filtering_or_deduplication(tmp_path: Path, monkeypatch) -> None:
    path = _write(tmp_path / "reviews", {**BROAD, "versions": ["3"]})
    monkeypatch.setattr(reconciliation, "MAX_COMPARISONS", 1)
    assert _compare(path, PAIR, PAIR).unmatched_decisions == ("review-2",)
    with pytest.raises(ReconciliationError, match="comparisons"):
        _compare(path, PAIR, ("ADV-1", "pkg:generic/demo@2"))
    monkeypatch.setattr(reconciliation, "MAX_PAIRS", 1)
    with pytest.raises(ReconciliationError, match="at most 1"):
        _compare(path, PAIR, PAIR)
    monkeypatch.setattr(reconciliation, "MAX_PAIR_BYTES", 1)
    with pytest.raises(ReconciliationError, match="bytes"):
        _compare(path, PAIR)
