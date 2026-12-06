import json
from datetime import date
from pathlib import Path

import pytest

from openlens.modules import threat_intel as ti

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def kev():
    return json.loads((FIXTURES / "kev_sample.json").read_text())


def test_load_kev_validates_format(kev):
    assert ti.load_kev(lambda url: kev)["catalogVersion"] == "2026.12.01"
    with pytest.raises(ValueError):
        ti.load_kev(lambda url: {"nope": []})


def test_summary_counts(kev):
    summary = ti.summarize(kev, days=30, today=date(2026, 12, 6))
    assert summary["total"] == 6
    assert summary["top_vendors"][0] == ("Microsoft", 3)
    assert summary["ransomware"] == {"known": 2, "total": 6, "share": 0.3333}
    assert summary["per_month"]["2025-03"] == 2
    assert [v["cveID"] for v in summary["recent"]] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert ("CWE-416", 2) in summary["top_cwes"]


def test_vendor_filter(kev):
    summary = ti.summarize(kev, vendor="microsoft", today=date(2026, 12, 6))
    assert summary["total"] == 3
    assert summary["vendor_filter"] == "microsoft"


def test_fetch_epss_batches_and_skips_bad_rows():
    calls = []

    def fake(url):
        calls.append(url)
        return {"data": [
            {"cve": "CVE-2026-0001", "epss": "0.5", "percentile": "0.9"},
            {"cve": "CVE-2026-0002", "epss": "oops", "percentile": "0.1"},
        ]}

    scores = ti.fetch_epss(["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"], fake, batch_size=2)
    assert len(calls) == 2
    assert scores == {"CVE-2026-0001": {"epss": 0.5, "percentile": 0.9}}


def test_refang_and_defang_round_trip():
    assert ti.refang("hxxps://evil[.]example[.]com/a") == "https://evil.example.com/a"
    assert ti.defang("https://evil.example.com") == "hxxps://evil[.]example[.]com"


def test_extract_iocs():
    sha256 = "a" * 64
    text = f"""
    Beacon to hxxp://bad[.]example[.]org/payload and 203.0.113.7, also 999.1.1.1 (invalid).
    Dropper payload.exe has hash {sha256}. Exploits CVE-2026-0001 and cve-2025-12345.
    """
    iocs = ti.extract_iocs(text)
    assert iocs["urls"] == ["http://bad.example.org/payload"]
    assert iocs["ipv4"] == ["203.0.113.7"]
    assert "bad.example.org" in iocs["domains"]
    assert "payload.exe" not in iocs["domains"]
    assert iocs["sha256"] == [sha256]
    assert iocs["cves"] == ["CVE-2025-12345", "CVE-2026-0001"]
