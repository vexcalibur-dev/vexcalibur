"""Previous OpenVEX documents must fit both the byte budget and product profile."""

import json
from pathlib import Path

import pytest

from vexcalibur import api, openvex_revision


@pytest.mark.parametrize("previous", ["12345", "\u00e9" * 3])
def test_previous_byte_budget(previous: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(openvex_revision, "MAX_GENERATED_DOCUMENT_BYTES", 4)
    with pytest.raises(api.OpenVexRenderError, match="previous OpenVEX"):
        api.OpenVexJsonRenderer("Test", previous=previous)


@pytest.mark.parametrize("product", [None, {"@id": "pkg:pypi/demo@1"}])
def test_invalid_previous_product(product: object) -> None:
    path = Path(__file__).parent / "golden" / "openvex-vex-all-analysis-states.json"
    data = json.loads(path.read_bytes())
    data["statements"][0]["products"] = [product]
    with pytest.raises(api.OpenVexRenderError, match="previous OpenVEX"):
        api.OpenVexJsonRenderer("Test", previous=json.dumps(data))


def test_previous_structured_justification() -> None:
    path = Path(__file__).parent / "golden" / "openvex-vex-all-analysis-states.json"
    data = json.loads(path.read_bytes())
    statement = next(s for s in data["statements"] if s["status"] == "not_affected")
    del statement["impact_statement"]
    statement["justification"] = "vulnerable_code_not_present"
    api.OpenVexJsonRenderer("Test", previous=json.dumps(data))
    statement["justification"] = "unrecognized"
    with pytest.raises(api.OpenVexRenderError, match="previous OpenVEX"):
        api.OpenVexJsonRenderer("Test", previous=json.dumps(data))
