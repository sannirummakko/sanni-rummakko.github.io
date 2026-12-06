"""Open-source threat intelligence from public vulnerability feeds.

* CISA Known Exploited Vulnerabilities (KEV) catalogue
* FIRST EPSS exploit-probability scores (optional enrichment)
* An indicator-of-compromise (IOC) extractor that understands defanged text
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from datetime import date, timedelta
from typing import Any, Callable

from ..http import fetch_json

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={cves}"


def load_kev(fetch: Callable[[str], Any] = fetch_json) -> dict[str, Any]:
    data = fetch(KEV_URL)
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("unexpected KEV feed format")
    return data


def _added(vuln: dict[str, Any]) -> date | None:
    try:
        return date.fromisoformat(vuln.get("dateAdded", ""))
    except ValueError:
        return None


def filter_vendor(vulns: list[dict[str, Any]], vendor: str) -> list[dict[str, Any]]:
    needle = vendor.lower()
    return [v for v in vulns if needle in v.get("vendorProject", "").lower()]


def added_per_month(vulns: list[dict[str, Any]]) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for vuln in vulns:
        added = _added(vuln)
        if added:
            counts[f"{added.year:04d}-{added.month:02d}"] += 1
    return dict(sorted(counts.items()))


def top_counts(vulns: list[dict[str, Any]], field: str, n: int = 10) -> list[tuple[str, int]]:
    counts = Counter(v.get(field) or "unknown" for v in vulns)
    return counts.most_common(n)


def ransomware_stats(vulns: list[dict[str, Any]]) -> dict[str, Any]:
    known = sum(1 for v in vulns if v.get("knownRansomwareCampaignUse") == "Known")
    total = len(vulns)
    return {"known": known, "total": total, "share": round(known / total, 4) if total else 0.0}


def recent(vulns: list[dict[str, Any]], days: int, today: date) -> list[dict[str, Any]]:
    cutoff = today - timedelta(days=days)
    selected = [v for v in vulns if (a := _added(v)) and a >= cutoff]
    return sorted(selected, key=lambda v: v.get("dateAdded", ""), reverse=True)


def fetch_epss(
    cves: list[str], fetch: Callable[[str], Any] = fetch_json, batch_size: int = 50
) -> dict[str, dict[str, float]]:
    """Return ``{cve: {"epss": p, "percentile": q}}`` for the given CVE ids."""
    scores: dict[str, dict[str, float]] = {}
    for start in range(0, len(cves), batch_size):
        batch = cves[start : start + batch_size]
        payload = fetch(EPSS_URL.format(cves=",".join(batch)))
        for row in payload.get("data", []):
            try:
                scores[row["cve"]] = {
                    "epss": float(row["epss"]),
                    "percentile": float(row["percentile"]),
                }
            except (KeyError, ValueError):
                continue
    return scores


def summarize(
    data: dict[str, Any],
    *,
    vendor: str | None = None,
    days: int = 30,
    top_n: int = 10,
    today: date | None = None,
) -> dict[str, Any]:
    """Headline statistics for the catalogue (optionally for one vendor)."""
    today = today or date.today()
    vulns = data["vulnerabilities"]
    if vendor:
        vulns = filter_vendor(vulns, vendor)
    return {
        "catalog_version": data.get("catalogVersion"),
        "date_released": data.get("dateReleased"),
        "vendor_filter": vendor,
        "total": len(vulns),
        "top_vendors": top_counts(vulns, "vendorProject", top_n),
        "top_products": top_counts(vulns, "product", top_n),
        "top_cwes": Counter(c for v in vulns for c in (v.get("cwes") or [])).most_common(top_n),
        "per_month": added_per_month(vulns),
        "ransomware": ransomware_stats(vulns),
        "window_days": days,
        "recent": recent(vulns, days, today),
    }


# --------------------------------------------------------------------------
# IOC extraction
# --------------------------------------------------------------------------

_IGNORED_SUFFIXES = {
    "exe", "dll", "txt", "js", "py", "png", "jpg", "jpeg", "gif", "pdf", "doc",
    "docx", "zip", "json", "xml", "html", "md", "sh", "bat", "ps1", "log", "tmp",
}
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


def refang(text: str) -> str:
    """Undo common defanging so indicators can be matched."""
    text = re.sub(r"hxxp", "http", text, flags=re.I)
    for fanged, plain in (("[://]", "://"), ("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":")):
        text = text.replace(fanged, plain)
    return text


def defang(value: str) -> str:
    """Make an indicator safe to paste into reports and chat."""
    return value.replace("http", "hxxp").replace(".", "[.]")


def extract_iocs(text: str) -> dict[str, list[str]]:
    """Extract IPv4 addresses, domains, URLs, hashes and CVE ids from free text."""
    text = refang(text)
    urls = sorted({m.rstrip(".,;") for m in _URL_RE.findall(text)})
    ips = sorted(
        {m for m in _IPV4_RE.findall(text) if _is_ip(m)}, key=lambda s: ipaddress.ip_address(s)
    )
    domains = {
        m.lower()
        for m in _DOMAIN_RE.findall(text)
        if m.rsplit(".", 1)[-1].lower() not in _IGNORED_SUFFIXES
    }
    return {
        "urls": urls,
        "ipv4": [str(ip) for ip in ips],
        "domains": sorted(domains),
        "sha256": sorted(set(re.findall(r"\b[a-fA-F0-9]{64}\b", text))),
        "sha1": sorted(set(re.findall(r"\b[a-fA-F0-9]{40}\b", text))),
        "md5": sorted(set(re.findall(r"\b[a-fA-F0-9]{32}\b", text))),
        "cves": sorted({m.upper() for m in _CVE_RE.findall(text)}),
    }


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True
