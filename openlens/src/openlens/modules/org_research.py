"""Corporate research from public registries.

Uses the GLEIF Legal Entity Identifier (LEI) API, which covers *legal entities
only* (companies, funds, public bodies), never private individuals. Also
contains offline validators for Finnish business IDs (Y-tunnus) and LEIs.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any, Callable
from urllib.parse import urlencode

from ..http import FetchError, fetch_json

GLEIF_BASE = "https://api.gleif.org/api/v1"


@dataclass
class OrgRecord:
    lei: str
    legal_name: str
    status: str | None = None
    jurisdiction: str | None = None
    legal_form: str | None = None
    city: str | None = None
    country: str | None = None
    registration_status: str | None = None
    last_update: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_record(item: dict[str, Any]) -> OrgRecord:
    """Convert one GLEIF ``lei-records`` item into an :class:`OrgRecord`."""
    attrs = item.get("attributes") or {}
    entity = attrs.get("entity") or {}
    registration = attrs.get("registration") or {}
    address = entity.get("legalAddress") or {}
    legal_form = entity.get("legalForm") or {}
    return OrgRecord(
        lei=attrs.get("lei") or item.get("id", ""),
        legal_name=(entity.get("legalName") or {}).get("name", ""),
        status=entity.get("status"),
        jurisdiction=entity.get("jurisdiction"),
        legal_form=legal_form.get("id") or legal_form.get("other"),
        city=address.get("city"),
        country=address.get("country"),
        registration_status=registration.get("status"),
        last_update=registration.get("lastUpdateDate"),
    )


def search_legal_name(
    name: str, fetch: Callable[[str], Any] = fetch_json, limit: int = 10
) -> list[OrgRecord]:
    query = urlencode({"filter[entity.legalName]": name, "page[size]": limit})
    payload = fetch(f"{GLEIF_BASE}/lei-records?{query}")
    return [parse_record(item) for item in payload.get("data", [])]


def get_record(lei: str, fetch: Callable[[str], Any] = fetch_json) -> OrgRecord:
    payload = fetch(f"{GLEIF_BASE}/lei-records/{lei}")
    return parse_record(payload["data"])


def ownership_chain(
    lei: str, fetch: Callable[[str], Any] = fetch_json, max_depth: int = 5
) -> list[OrgRecord]:
    """Follow *direct parent* links upwards. The first item is the entity itself."""
    chain = [get_record(lei, fetch)]
    seen = {lei}
    while len(chain) <= max_depth:
        try:
            payload = fetch(f"{GLEIF_BASE}/lei-records/{chain[-1].lei}/direct-parent")
        except FetchError as exc:
            if exc.status == 404:  # no reported parent
                break
            raise
        data = payload.get("data")
        if not data:
            break
        parent = parse_record(data)
        if parent.lei in seen:  # defensive: avoid loops in bad data
            break
        seen.add(parent.lei)
        chain.append(parent)
    return chain


def to_mermaid(chain: list[OrgRecord]) -> str:
    """Render an ownership chain as a Mermaid flowchart (child -> parent)."""

    def label(rec: OrgRecord) -> str:
        name = rec.legal_name.replace('"', "'")
        return f'["{name}<br/>{rec.country or "?"} / {rec.lei}"]'

    lines = ["graph TD"]
    for index, record in enumerate(chain):
        lines.append(f"    N{index}{label(record)}")
    for index in range(len(chain) - 1):
        lines.append(f"    N{index} -->|owned by| N{index + 1}")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Offline identifier validators
# --------------------------------------------------------------------------

def validate_y_tunnus(value: str) -> bool:
    """Validate a Finnish business ID such as ``0112038-9`` (checksum mod 11)."""
    match = re.fullmatch(r"(\d{7})-(\d)", value.strip())
    if not match:
        return False
    digits, check = match.group(1), int(match.group(2))
    total = sum(int(d) * w for d, w in zip(digits, (7, 9, 10, 5, 8, 4, 2)))
    remainder = total % 11
    if remainder == 1:
        return False
    expected = 0 if remainder == 0 else 11 - remainder
    return expected == check


def validate_lei(value: str) -> bool:
    """Validate an ISO 17442 LEI (20 alphanumeric characters, ISO 7064 mod 97-10)."""
    lei = value.strip().upper()
    if not re.fullmatch(r"[0-9A-Z]{18}[0-9]{2}", lei):
        return False
    numeric = "".join(str(int(ch, 36)) for ch in lei)
    return int(numeric) % 97 == 1
