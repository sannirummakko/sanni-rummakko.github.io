"""Command-line interface: ``openlens <command> ...``."""

from __future__ import annotations

import argparse
import functools
import json
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from . import __version__, report
from .http import FetchError, fetch_json
from .modules import attack_surface, image_forensics, org_research, solar, threat_intel


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8")
        print(f"Wrote {out}")
    else:
        print(text)


def _as_json(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False, default=str)


def _fetcher(args: argparse.Namespace):
    return functools.partial(fetch_json, cache_dir=args.cache_dir) if args.cache_dir else fetch_json


def _parse_when(value: str) -> datetime:
    when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def cmd_surface(args: argparse.Namespace) -> int:
    if args.active and not args.authorized:
        print("Active checks require --authorized: confirm you own or may assess this domain.", file=sys.stderr)
        return 2
    result = attack_surface.analyze_domain(
        args.domain, fetch=_fetcher(args), resolve=args.resolve, active=args.active
    )
    _emit(_as_json(result) if args.format == "json" else report.surface_md(result), args.out)
    return 0


def cmd_threat(args: argparse.Namespace) -> int:
    data = threat_intel.load_kev(_fetcher(args))
    summary = threat_intel.summarize(data, vendor=args.vendor, days=args.days, top_n=args.top)
    epss = None
    if args.epss and summary["recent"]:
        epss = threat_intel.fetch_epss([v["cveID"] for v in summary["recent"]], _fetcher(args))
    if args.format == "json":
        _emit(_as_json({"summary": summary, "epss": epss}), args.out)
    else:
        _emit(report.threat_md(summary, epss), args.out)
    return 0


def cmd_ioc(args: argparse.Namespace) -> int:
    text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8", errors="ignore")
    iocs = threat_intel.extract_iocs(text)
    _emit(_as_json(iocs) if args.format == "json" else report.iocs_md(iocs), args.out)
    return 0


def cmd_org(args: argparse.Namespace) -> int:
    fetch = _fetcher(args)
    records = org_research.search_legal_name(args.name, fetch, limit=args.limit)
    mermaid = None
    if args.chain and records:
        mermaid = org_research.to_mermaid(org_research.ownership_chain(records[0].lei, fetch))
    if args.format == "json":
        _emit(_as_json({"records": [r.to_dict() for r in records], "mermaid": mermaid}), args.out)
    else:
        _emit(report.org_md([r.to_dict() for r in records], mermaid), args.out)
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    validator = org_research.validate_y_tunnus if args.kind == "ytunnus" else org_research.validate_lei
    valid = validator(args.value)
    print(f"{args.kind} {args.value}: {'valid' if valid else 'INVALID'}")
    return 0 if valid else 1


def cmd_image(args: argparse.Namespace) -> int:
    result = image_forensics.analyze_image(args.path, ela_out=args.ela)
    if args.compare:
        other = image_forensics.average_hash(args.compare)
        result["comparison"] = {
            "other": args.compare,
            "average_hash_distance": image_forensics.hamming(result["hashes"]["average_hash"], other),
        }
    _emit(_as_json(result) if args.format == "json" else report.image_md(result), args.out)
    if args.compare:
        print(f"Average-hash distance to {args.compare}: {result['comparison']['average_hash_distance']} (0-5 usually means near-duplicate)")
    return 0


def cmd_sun(args: argparse.Namespace) -> int:
    when = _parse_when(args.datetime)
    elevation, azimuth = solar.solar_position(args.lat, args.lon, when)
    shadow = solar.shadow_length(1.0, elevation)
    text = report.sun_md(
        args.lat, args.lon, when.isoformat(), elevation, azimuth, solar.shadow_bearing(azimuth), shadow
    )
    _emit(text, args.out)
    return 0


def cmd_sunmatch(args: argparse.Namespace) -> int:
    elevation = solar.elevation_from_shadow(args.object_height, args.shadow_length)
    matches = solar.plausible_times(
        args.lat, args.lon, date.fromisoformat(args.date), elevation, tolerance=args.tolerance
    )
    print(f"Observed sun elevation: {elevation:.2f} degrees")
    if not matches:
        print("No time on this date matches. The claimed place/date may be inconsistent with the shadows.")
        return 1
    print(f"{len(matches)} matching minutes between {matches[0]['utc']} and {matches[-1]['utc']} UTC:")
    morning, afternoon = matches[0], matches[-1]
    for label, row in (("first", morning), ("last", afternoon)):
        print(f"  {label}: {row['utc']}  azimuth {row['azimuth']}  shadow points to {row['shadow_bearing']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="openlens", description="Ethics-first OSINT toolkit.")
    parser.add_argument("--version", action="version", version=f"openlens {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser, with_cache: bool = True) -> None:
        p.add_argument("--format", choices=["md", "json"], default="md")
        p.add_argument("--out", help="write the report to this file")
        if with_cache:
            p.add_argument("--cache-dir", help="cache API responses on disk")

    p = sub.add_parser("surface", help="passive attack-surface map of a domain you are allowed to assess")
    p.add_argument("domain")
    p.add_argument("--resolve", action="store_true", help="resolve hostnames via DNS")
    p.add_argument("--active", action="store_true", help="fetch security headers from each host")
    p.add_argument("--authorized", action="store_true", help="confirm you are authorised to run active checks")
    common(p)
    p.set_defaults(func=cmd_surface)

    p = sub.add_parser("threat", help="CISA KEV statistics and recent additions")
    p.add_argument("--vendor", help="filter by vendor name (substring)")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--top", type=int, default=10)
    p.add_argument("--epss", action="store_true", help="add EPSS scores for recent entries")
    common(p)
    p.set_defaults(func=cmd_threat)

    p = sub.add_parser("ioc", help="extract indicators of compromise from a text file (or - for stdin)")
    p.add_argument("file")
    common(p, with_cache=False)
    p.set_defaults(func=cmd_ioc)

    p = sub.add_parser("org", help="look up legal entities in the GLEIF LEI index")
    p.add_argument("name")
    p.add_argument("--limit", type=int, default=10)
    p.add_argument("--chain", action="store_true", help="follow parent links for the first match")
    common(p)
    p.set_defaults(func=cmd_org)

    p = sub.add_parser("validate", help="offline identifier checks")
    p.add_argument("kind", choices=["ytunnus", "lei"])
    p.add_argument("value")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("image", help="metadata, hashes and error-level analysis for an image")
    p.add_argument("path")
    p.add_argument("--ela", help="write the ELA heatmap to this PNG path")
    p.add_argument("--compare", help="another image to compare by perceptual hash")
    common(p, with_cache=False)
    p.set_defaults(func=cmd_image)

    p = sub.add_parser("sun", help="sun position and shadow direction for a place and time")
    p.add_argument("--lat", type=float, required=True)
    p.add_argument("--lon", type=float, required=True)
    p.add_argument("--datetime", required=True, help="ISO 8601, e.g. 2026-06-21T09:30:00+03:00")
    p.add_argument("--out")
    p.set_defaults(func=cmd_sun)

    p = sub.add_parser("sunmatch", help="when could this object/shadow pair occur at a place on a date?")
    p.add_argument("--lat", type=float, required=True)
    p.add_argument("--lon", type=float, required=True)
    p.add_argument("--date", required=True, help="YYYY-MM-DD")
    p.add_argument("--object-height", type=float, required=True)
    p.add_argument("--shadow-length", type=float, required=True)
    p.add_argument("--tolerance", type=float, default=2.0, help="degrees of elevation tolerance")
    p.set_defaults(func=cmd_sunmatch)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (FetchError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
