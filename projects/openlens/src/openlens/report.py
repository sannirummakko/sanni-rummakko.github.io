"""Markdown renderers for every module's result."""

from __future__ import annotations

from typing import Any, Iterable, Sequence

from .modules.threat_intel import defang


def md_table(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell).replace("|", "\\|") for cell in row) + " |")
    return "\n".join(lines)


def surface_md(result: dict[str, Any]) -> str:
    certs = result["certificates"]
    out = [
        f"# Attack surface report: {result['domain']}",
        "",
        f"_Generated {result['generated_at']} from public Certificate Transparency data._",
        "",
        f"- Certificates observed: **{result['certificate_count']}**",
        f"- Unique hostnames: **{result['subdomain_count']}**",
        f"- Wildcard certificates: **{len(result['wildcards'])}**",
        f"- Expired certificates: **{certs['expired']}**",
        f"- Issued in the last 30 days: **{certs['issued_last_30d']}**",
        f"- Earliest certificate: **{certs['earliest_not_before']}**",
        "",
        "## Certificate issuers",
        "",
        md_table(["Issuer", "Certificates"], certs["issuers"].items()),
        "",
    ]
    if result["interesting"]:
        out += [
            "## Hostnames worth a closer look",
            "",
            "Naming suggests non-production or sensitive services. These are leads, not findings.",
            "",
            md_table(["Hostname", "Tags"], ((h, ", ".join(t)) for h, t in result["interesting"].items())),
            "",
        ]
    if "resolved" in result:
        out += [
            "## DNS resolution",
            "",
            md_table(["Hostname", "Addresses"], ((h, ", ".join(ips) or "does not resolve") for h, ips in result["resolved"].items())),
            "",
        ]
    if "headers" in result:
        rows = []
        for host, graded in result["headers"].items():
            if graded is None:
                rows.append((host, "unreachable", "", ""))
            else:
                missing = ", ".join(m["header"] for m in graded["missing"]) or "none"
                rows.append((host, f"{graded['score']}/100", missing, "; ".join(graded["notes"])))
        out += ["## Security headers (active check)", "", md_table(["Host", "Score", "Missing", "Notes"], rows), ""]
    shown = result["subdomains"][:200]
    out += ["## Hostnames", "", "\n".join(f"- `{h}`" for h in shown)]
    if len(result["subdomains"]) > len(shown):
        out.append(f"- … and {len(result['subdomains']) - len(shown)} more (see JSON output)")
    return "\n".join(out) + "\n"


def threat_md(summary: dict[str, Any], epss: dict[str, dict[str, float]] | None = None) -> str:
    ransomware = summary["ransomware"]
    scope = f" (vendor filter: {summary['vendor_filter']})" if summary["vendor_filter"] else ""
    out = [
        f"# Known exploited vulnerabilities{scope}",
        "",
        f"_CISA KEV catalogue version {summary['catalog_version']}, released {summary['date_released']}._",
        "",
        f"- Vulnerabilities in scope: **{summary['total']}**",
        f"- Linked to known ransomware campaigns: **{ransomware['known']}** ({ransomware['share']:.1%})",
        "",
        "## Most affected vendors",
        "",
        md_table(["Vendor", "CVEs"], summary["top_vendors"]),
        "",
        "## Most affected products",
        "",
        md_table(["Product", "CVEs"], summary["top_products"]),
        "",
        "## Most common weakness types (CWE)",
        "",
        md_table(["CWE", "CVEs"], summary["top_cwes"]),
        "",
        "## Additions per month",
        "",
        md_table(["Month", "Added"], summary["per_month"].items()),
        "",
        f"## Added in the last {summary['window_days']} days",
        "",
    ]
    rows = []
    for vuln in summary["recent"]:
        row = [vuln["cveID"], vuln["dateAdded"], vuln["vendorProject"], vuln["product"]]
        if epss is not None:
            score = epss.get(vuln["cveID"])
            row.append(f"{score['epss']:.3f}" if score else "n/a")
        rows.append(row)
    headers = ["CVE", "Added", "Vendor", "Product"] + (["EPSS"] if epss is not None else [])
    out.append(md_table(headers, rows) if rows else "_None in this window._")
    return "\n".join(out) + "\n"


def iocs_md(iocs: dict[str, list[str]]) -> str:
    out = ["# Extracted indicators", "", "_Network indicators are shown defanged._", ""]
    for kind, values in iocs.items():
        if not values:
            continue
        shown = [defang(v) if kind in ("urls", "ipv4", "domains") else v for v in values]
        out += [f"## {kind} ({len(values)})", "", "\n".join(f"- `{v}`" for v in shown), ""]
    return "\n".join(out)


def org_md(records: list[dict[str, Any]], mermaid: str | None = None) -> str:
    out = [
        "# Organisation search results",
        "",
        "_Source: GLEIF Global LEI Index (legal entities only)._",
        "",
        md_table(
            ["LEI", "Legal name", "Country", "City", "Status", "Registration", "Updated"],
            ((r["lei"], r["legal_name"], r["country"], r["city"], r["status"], r["registration_status"], r["last_update"]) for r in records),
        ),
        "",
    ]
    if mermaid:
        out += ["## Ownership chain", "", "```mermaid", mermaid, "```", ""]
    return "\n".join(out)


def image_md(result: dict[str, Any]) -> str:
    file = result["file"]
    hashes = result["hashes"]
    out = [
        f"# Image analysis: {file['name']}",
        "",
        f"- Format: {file['format']}, {file['width']}x{file['height']}, {file['bytes']} bytes",
        f"- SHA-256: `{hashes['sha256']}`",
        f"- MD5: `{hashes['md5']}`",
        f"- Average hash: `{hashes['average_hash']}`  Difference hash: `{hashes['difference_hash']}`",
        "",
        "## Findings",
        "",
    ]
    if result["findings"]:
        out.append(md_table(["Severity", "Finding"], ((f["severity"], f["finding"]) for f in result["findings"])))
    else:
        out.append("_No notable metadata findings._")
    if result["gps"]:
        gps = result["gps"]
        out += ["", "## Embedded location", "", f"{gps['lat']}, {gps['lon']} ([map]({gps['map_url']}))"]
    ela = result["ela"]
    out += [
        "",
        "## Error level analysis",
        "",
        f"- Max difference: {ela['max_difference']}, mean difference: {ela['mean_difference']}",
        f"- Reliable for this format: {'yes' if ela['reliable'] else 'no (not a JPEG)'}",
    ]
    if ela["heatmap"]:
        out.append(f"- Heatmap written to `{ela['heatmap']}`")
    if result["exif"]:
        out += ["", "## EXIF", "", md_table(["Tag", "Value"], sorted(result["exif"].items()))]
    out += ["", "> ELA and metadata are leads, not proof. Corroborate with reverse image search and geolocation."]
    return "\n".join(out) + "\n"


def sun_md(
    lat: float, lon: float, when: str, elevation: float, azimuth: float, bearing: float,
    shadow: float | None = None,
) -> str:
    out = [
        "# Sun position",
        "",
        f"- Location: {lat}, {lon}",
        f"- Time (UTC): {when}",
        f"- Sun elevation: **{elevation:.2f}°**, azimuth: **{azimuth:.1f}°** (clockwise from true north)",
        f"- Shadows point towards **{bearing:.1f}°**",
    ]
    if shadow is not None:
        out.append(f"- Shadow length per unit of object height: **{shadow:.2f}**")
    else:
        out.append("- The sun is below the horizon.")
    return "\n".join(out) + "\n"
