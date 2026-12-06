"""Passive attack-surface mapping from public Certificate Transparency logs.

By default this module only reads public data (crt.sh). Optional steps:

* ``resolve``: ordinary DNS lookups for the discovered hostnames.
* ``active``: one HTTPS request per host to review security headers. Only use
  this against assets you own or are explicitly authorised to assess.
"""

from __future__ import annotations

import re
import socket
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import quote

from ..http import fetch_json, user_agent

CT_URL = "https://crt.sh/?q={query}&output=json"

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$"
)

# Hostname tokens that often indicate non-production or sensitive services.
INTERESTING_TOKENS = {
    "dev", "test", "staging", "stage", "uat", "qa", "beta", "old", "backup",
    "admin", "vpn", "internal", "intranet", "jenkins", "gitlab", "git", "jira",
    "grafana", "kibana", "sso", "login", "mail", "webmail", "api", "ftp",
}

# (header, weight, advice)
SECURITY_HEADERS = [
    ("strict-transport-security", 25, "Add HSTS (max-age of at least 6 months)."),
    ("content-security-policy", 25, "Add a Content-Security-Policy."),
    ("x-content-type-options", 15, "Set X-Content-Type-Options: nosniff."),
    ("x-frame-options", 15, "Set X-Frame-Options or CSP frame-ancestors."),
    ("referrer-policy", 10, "Set a Referrer-Policy."),
    ("permissions-policy", 10, "Set a Permissions-Policy."),
]
DISCLOSURE_HEADERS = ("server", "x-powered-by")


def normalize_domain(value: str) -> str:
    """Lower-case and validate a domain name; raise ValueError if invalid."""
    domain = value.strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise ValueError(f"not a valid domain name: {value!r}")
    return domain


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _issuer_org(issuer_name: str) -> str:
    match = re.search(r"O=([^,]+)", issuer_name or "")
    return match.group(1).strip() if match else (issuer_name or "unknown")


def parse_ct_records(records: list[dict[str, Any]], domain: str) -> tuple[set[str], set[str]]:
    """Return ``(hostnames, wildcard_names)`` found in crt.sh records."""
    names: set[str] = set()
    wildcards: set[str] = set()
    for record in records:
        raw_values = (record.get("name_value") or "").splitlines()
        raw_values.append(record.get("common_name") or "")
        for raw in raw_values:
            name = raw.strip().lower()
            if not name or "@" in name:
                continue
            if name.startswith("*."):
                wildcards.add(name)
                name = name[2:]
            if name == domain or name.endswith("." + domain):
                names.add(name)
    return names, wildcards


def summarize_certs(records: list[dict[str, Any]], today: datetime) -> dict[str, Any]:
    """Issuer mix, expired certificates and recent issuance."""
    issuers: Counter[str] = Counter()
    earliest: datetime | None = None
    expired = 0
    recent = 0
    for record in records:
        issuers[_issuer_org(record.get("issuer_name", ""))] += 1
        not_before = _parse_ts(record.get("not_before"))
        not_after = _parse_ts(record.get("not_after"))
        if not_before:
            if earliest is None or not_before < earliest:
                earliest = not_before
            if not_before >= today - timedelta(days=30):
                recent += 1
        if not_after and not_after < today:
            expired += 1
    return {
        "issuers": dict(issuers.most_common()),
        "expired": expired,
        "issued_last_30d": recent,
        "earliest_not_before": earliest.date().isoformat() if earliest else None,
    }


def classify_hostname(host: str, domain: str) -> list[str]:
    """Return the 'interesting' tokens found in the part of ``host`` left of ``domain``."""
    if host == domain:
        return []
    prefix = host[: -len(domain)].rstrip(".")
    tokens = {t for t in re.split(r"[.\-_0-9]+", prefix) if t}
    return sorted(tokens & INTERESTING_TOKENS)


def grade_headers(headers: dict[str, str]) -> dict[str, Any]:
    """Score a set of HTTP response headers from 0 to 100."""
    lowered = {k.lower(): v for k, v in headers.items()}
    score = 0
    present: list[str] = []
    missing: list[dict[str, str]] = []
    for name, weight, advice in SECURITY_HEADERS:
        if name in lowered:
            score += weight
            present.append(name)
        else:
            missing.append({"header": name, "advice": advice})
    notes: list[str] = []
    hsts = lowered.get("strict-transport-security", "")
    match = re.search(r"max-age=(\d+)", hsts)
    if hsts and (not match or int(match.group(1)) < 15552000):
        notes.append("HSTS max-age is shorter than 6 months.")
    for name in DISCLOSURE_HEADERS:
        if name in lowered:
            notes.append(f"{name} header discloses: {lowered[name]}")
    return {"score": score, "present": present, "missing": missing, "notes": notes}


def fetch_security_headers(host: str, timeout: float = 10) -> dict[str, str] | None:
    """Single HEAD request to ``https://host/``. Active: needs authorisation."""
    request = urllib.request.Request(
        f"https://{host}/", method="HEAD", headers={"User-Agent": user_agent()}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return dict(response.headers.items())
    except urllib.error.HTTPError as exc:
        return dict(exc.headers.items())
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def resolve_host(host: str) -> list[str]:
    """Resolve ``host`` to its unique IP addresses (empty list if it does not resolve)."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    return sorted({info[4][0] for info in infos})


def analyze_domain(
    domain: str,
    *,
    fetch: Callable[[str], Any] = fetch_json,
    resolve: bool = False,
    active: bool = False,
    header_fetcher: Callable[[str], dict[str, str] | None] = fetch_security_headers,
    today: datetime | None = None,
) -> dict[str, Any]:
    """Map the public footprint of ``domain``."""
    domain = normalize_domain(domain)
    today = today or datetime.now(timezone.utc)
    records = fetch(CT_URL.format(query=quote(f"%.{domain}")))
    if not isinstance(records, list):
        raise ValueError("unexpected response from certificate transparency source")

    hostnames, wildcards = parse_ct_records(records, domain)
    interesting = {
        host: tags for host in sorted(hostnames) if (tags := classify_hostname(host, domain))
    }
    result: dict[str, Any] = {
        "domain": domain,
        "generated_at": today.isoformat(timespec="seconds"),
        "certificate_count": len(records),
        "subdomain_count": len(hostnames),
        "subdomains": sorted(hostnames),
        "wildcards": sorted(wildcards),
        "interesting": interesting,
        "certificates": summarize_certs(records, today),
    }
    if resolve:
        result["resolved"] = {host: resolve_host(host) for host in sorted(hostnames)}
    if active:
        graded: dict[str, Any] = {}
        for host in sorted(hostnames):
            headers = header_fetcher(host)
            graded[host] = grade_headers(headers) if headers is not None else None
        result["headers"] = graded
    return result
