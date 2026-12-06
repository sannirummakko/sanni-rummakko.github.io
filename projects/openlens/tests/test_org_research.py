import json
from pathlib import Path

import pytest

from openlens.http import FetchError
from openlens.modules import org_research as org

FIXTURES = Path(__file__).parent / "fixtures"


def _item(lei, name, country="FI"):
    return {
        "id": lei,
        "attributes": {
            "lei": lei,
            "entity": {"legalName": {"name": name}, "legalAddress": {"country": country}},
            "registration": {},
        },
    }


def test_search_parses_records():
    sample = json.loads((FIXTURES / "gleif_search_sample.json").read_text())
    urls = []

    def fake(url):
        urls.append(url)
        return sample

    records = org.search_legal_name("Example Child", fake)
    assert "filter%5Bentity.legalName%5D=Example+Child" in urls[0]
    assert records[0].lei == "5493001KJTIIGC8Y1R12"
    assert records[0].city == "Tampere"
    assert records[0].to_dict()["jurisdiction"] == "FI"


def test_parse_record_tolerates_missing_fields():
    record = org.parse_record({"id": "X"})
    assert record.lei == "X" and record.legal_name == ""


def test_ownership_chain_stops_on_404_and_builds_mermaid():
    base = org.GLEIF_BASE
    responses = {
        f"{base}/lei-records/CHILD": {"data": _item("CHILD", "Child Oy")},
        f"{base}/lei-records/CHILD/direct-parent": {"data": _item("PARENT", "Parent Group Oyj")},
        f"{base}/lei-records/PARENT/direct-parent": FetchError("no parent", status=404),
        f"{base}/lei-records/PARENT": {"data": _item("PARENT", "Parent Group Oyj")},
    }

    def fake(url):
        value = responses[url]
        if isinstance(value, Exception):
            raise value
        return value

    chain = org.ownership_chain("CHILD", fake)
    assert [r.lei for r in chain] == ["CHILD", "PARENT"]
    diagram = org.to_mermaid(chain)
    assert diagram.startswith("graph TD")
    assert "N0 -->|owned by| N1" in diagram


def test_ownership_chain_breaks_cycles():
    base = org.GLEIF_BASE

    def fake(url):
        if url.endswith("/direct-parent"):
            lei = url.split("/")[-2]
            return {"data": _item("B" if lei == "A" else "A", "x")}
        return {"data": _item("A", "x")}

    assert [r.lei for r in org.ownership_chain("A", fake)] == ["A", "B"]


def test_ownership_chain_propagates_other_errors():
    def fake(url):
        if url.endswith("/direct-parent"):
            raise FetchError("boom", status=500)
        return {"data": _item("A", "x")}

    with pytest.raises(FetchError):
        org.ownership_chain("A", fake)


@pytest.mark.parametrize("value,expected", [
    ("0112038-9", True),   # Nokia Oyj
    ("0112038-8", False),
    ("0112038", False),
    ("abcdefg-1", False),
    ("1234567-1", True),   # weighted sum 153, remainder 10, check digit 1
])
def test_validate_y_tunnus(value, expected):
    assert org.validate_y_tunnus(value) is expected


def test_y_tunnus_with_remainder_one_is_never_valid():
    # weighted sum 45 -> remainder 1, which has no valid check digit
    assert not any(org.validate_y_tunnus(f"0009000-{d}") for d in range(10))


def _make_lei(prefix18: str) -> str:
    digits = "".join(str(int(c, 36)) for c in prefix18)
    check = 98 - (int(digits + "00") % 97)
    return f"{prefix18}{check:02d}"


def test_validate_lei_with_generated_checksum():
    lei = _make_lei("5493001KJTIIGC8Y1R")
    assert org.validate_lei(lei)
    broken = lei[:-1] + str((int(lei[-1]) + 1) % 10)
    assert not org.validate_lei(broken)
    assert not org.validate_lei("too-short")
