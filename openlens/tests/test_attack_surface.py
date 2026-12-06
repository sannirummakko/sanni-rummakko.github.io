import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from openlens.modules import attack_surface as asf

FIXTURES = Path(__file__).parent / "fixtures"
TODAY = datetime(2026, 12, 6, tzinfo=timezone.utc)


@pytest.fixture
def records():
    return json.loads((FIXTURES / "crtsh_sample.json").read_text())


def test_normalize_domain_accepts_and_rejects():
    assert asf.normalize_domain(" Example.COM. ") == "example.com"
    for bad in ("localhost", "exa mple.com", "http://example.com", "-bad.com", ""):
        with pytest.raises(ValueError):
            asf.normalize_domain(bad)


def test_parse_ct_records_filters_out_of_scope_names(records):
    names, wildcards = asf.parse_ct_records(records, "example.com")
    assert names == {
        "example.com", "www.example.com", "dev-api.example.com",
        "vpn.example.com", "admin.staging.example.com",
    }
    assert wildcards == {"*.example.com"}


def test_classify_hostname():
    assert asf.classify_hostname("dev-api.example.com", "example.com") == ["api", "dev"]
    assert asf.classify_hostname("admin.staging.example.com", "example.com") == ["admin", "staging"]
    assert asf.classify_hostname("www.example.com", "example.com") == []
    assert asf.classify_hostname("example.com", "example.com") == []


def test_summarize_certs(records):
    summary = asf.summarize_certs(records, TODAY)
    assert summary["expired"] == 2
    assert summary["issued_last_30d"] == 2
    assert summary["earliest_not_before"] == "2024-01-10"
    assert summary["issuers"]["Let's Encrypt"] == 4


def test_grade_headers():
    full = {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
    }
    assert asf.grade_headers(full)["score"] == 100
    empty = asf.grade_headers({"Server": "Apache/2.4.1"})
    assert empty["score"] == 0
    assert any("Apache" in note for note in empty["notes"])
    weak = asf.grade_headers({"Strict-Transport-Security": "max-age=60"})
    assert any("shorter" in note for note in weak["notes"])


def test_analyze_domain_offline(records):
    seen = []

    def fake_fetch(url):
        seen.append(url)
        return records

    result = asf.analyze_domain("Example.com", fetch=fake_fetch, today=TODAY)
    assert "%25.example.com" in seen[0]
    assert result["subdomain_count"] == 5
    assert result["certificate_count"] == 5
    assert set(result["interesting"]) == {
        "dev-api.example.com", "vpn.example.com", "admin.staging.example.com",
    }
    assert "headers" not in result and "resolved" not in result


def test_active_mode_uses_injected_fetcher(records):
    result = asf.analyze_domain(
        "example.com",
        fetch=lambda url: records,
        active=True,
        header_fetcher=lambda host: {"X-Frame-Options": "DENY"} if host == "www.example.com" else None,
        today=TODAY,
    )
    assert result["headers"]["www.example.com"]["score"] == 15
    assert result["headers"]["vpn.example.com"] is None


def test_unexpected_response_raises():
    with pytest.raises(ValueError):
        asf.analyze_domain("example.com", fetch=lambda url: {"error": "x"})
