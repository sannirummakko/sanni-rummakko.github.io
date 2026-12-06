"""Image verification helpers: metadata, hashes, similarity and error-level analysis.

Important: none of these techniques *prove* authenticity or manipulation. They
produce leads that must be corroborated (reverse image search, geolocation,
original-source checks). No facial recognition is implemented, by design.
"""

from __future__ import annotations

import hashlib
import io
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from PIL import ExifTags, Image, ImageChops, ImageEnhance, ImageStat

EDITOR_KEYWORDS = (
    "photoshop", "gimp", "lightroom", "snapseed", "affinity", "pixelmator",
    "paint.net", "canva", "picsart", "facetune",
)
_POINTER_TAGS = {"ExifOffset", "GPSInfo", "InteropOffset"}
_SKIPPED_TAGS = {"MakerNote", "PrintImageMatching"}


def file_hashes(path: str | Path) -> dict[str, str]:
    sha256, md5 = hashlib.sha256(), hashlib.md5()  # md5 only for lookup compatibility
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            sha256.update(chunk)
            md5.update(chunk)
    return {"sha256": sha256.hexdigest(), "md5": md5.hexdigest()}


def _clean(value: Any) -> Any:
    if isinstance(value, bytes):
        text = value.decode("utf-8", "ignore").strip("\x00 ")
        return text if text and text.isprintable() else f"<{len(value)} bytes>"
    if isinstance(value, (tuple, list)):
        return [_clean(v) for v in value]
    if isinstance(value, (str, bool, int)) or value is None:
        return value
    try:
        return float(value)
    except (TypeError, ValueError):
        return str(value)


def extract_exif(path: str | Path) -> dict[str, Any]:
    """Return ``{"exif": {...}, "gps": {...}}`` with human-readable tag names."""
    with Image.open(path) as image:
        exif = image.getexif()
        tags: dict[str, Any] = {}
        for key, value in exif.items():
            name = ExifTags.TAGS.get(key, str(key))
            if name not in _POINTER_TAGS and name not in _SKIPPED_TAGS:
                tags[name] = _clean(value)
        for key, value in exif.get_ifd(ExifTags.IFD.Exif).items():
            name = ExifTags.TAGS.get(key, str(key))
            if name not in _POINTER_TAGS and name not in _SKIPPED_TAGS:
                tags[name] = _clean(value)
        gps = {
            ExifTags.GPSTAGS.get(key, str(key)): _clean(value)
            for key, value in exif.get_ifd(ExifTags.IFD.GPSInfo).items()
        }
    return {"exif": tags, "gps": gps}


def _dms_to_decimal(dms: list[float], ref: str) -> float:
    degrees, minutes, seconds = (float(x) for x in dms)
    value = degrees + minutes / 60 + seconds / 3600
    return -value if ref in ("S", "W") else value


def gps_to_decimal(gps: dict[str, Any]) -> dict[str, Any] | None:
    """Convert EXIF GPS tags to decimal degrees, or None if absent/invalid."""
    try:
        lat = _dms_to_decimal(gps["GPSLatitude"], gps["GPSLatitudeRef"])
        lon = _dms_to_decimal(gps["GPSLongitude"], gps["GPSLongitudeRef"])
    except (KeyError, TypeError, ValueError):
        return None
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    return {
        "lat": round(lat, 6),
        "lon": round(lon, 6),
        "map_url": f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}#map=16/{lat:.6f}/{lon:.6f}",
    }


def _parse_exif_time(value: Any) -> datetime | None:
    try:
        return datetime.strptime(str(value), "%Y:%m:%d %H:%M:%S")
    except ValueError:
        return None


def assess_metadata(exif: dict[str, Any], gps: dict[str, Any], image_format: str | None) -> list[dict[str, str]]:
    """Turn raw metadata into reviewable findings (leads, not verdicts)."""
    findings: list[dict[str, str]] = []
    if not exif and not gps:
        findings.append({
            "severity": "info",
            "finding": "No EXIF metadata. Common after upload to social media or messaging apps, "
                       "or after deliberate stripping.",
        })
    software = str(exif.get("Software", "")).lower()
    for keyword in EDITOR_KEYWORDS:
        if keyword in software:
            findings.append({
                "severity": "medium",
                "finding": f"Software tag mentions an image editor ({exif['Software']}).",
            })
            break
    modified = _parse_exif_time(exif.get("DateTime"))
    original = _parse_exif_time(exif.get("DateTimeOriginal"))
    if modified and original and abs((modified - original).total_seconds()) > 60:
        findings.append({
            "severity": "medium",
            "finding": f"File modified ({modified}) after capture time ({original}).",
        })
    if gps_to_decimal(gps):
        findings.append({
            "severity": "info",
            "finding": "GPS coordinates are embedded. Verify them against visual evidence; "
                       "they can be edited or spoofed.",
        })
    if image_format and image_format.upper() not in ("JPEG", "TIFF", "HEIF", "WEBP") and not exif:
        findings.append({
            "severity": "info",
            "finding": f"{image_format} files rarely carry camera EXIF data.",
        })
    return findings


def _pixels(image: Image.Image) -> list[int]:
    """Flat pixel list, using the non-deprecated Pillow API when available."""
    getter = getattr(image, "get_flattened_data", None) or image.getdata
    return list(getter())


def average_hash(path: str | Path, size: int = 8) -> str:
    """64-bit average hash: robust to resizing and mild recompression."""
    with Image.open(path) as image:
        small = image.convert("L").resize((size, size), Image.Resampling.LANCZOS)
    pixels = _pixels(small)
    mean = sum(pixels) / len(pixels)
    bits = "".join("1" if p > mean else "0" for p in pixels)
    return f"{int(bits, 2):0{size * size // 4}x}"


def difference_hash(path: str | Path, size: int = 8) -> str:
    """64-bit difference hash: sensitive to gradients, good for near-duplicates."""
    with Image.open(path) as image:
        small = image.convert("L").resize((size + 1, size), Image.Resampling.LANCZOS)
    pixels = _pixels(small)
    bits = ""
    for row in range(size):
        offset = row * (size + 1)
        for col in range(size):
            bits += "1" if pixels[offset + col] > pixels[offset + col + 1] else "0"
    return f"{int(bits, 2):0{size * size // 4}x}"


def hamming(hash_a: str, hash_b: str) -> int:
    """Number of differing bits between two hex hashes (0 = identical)."""
    return (int(hash_a, 16) ^ int(hash_b, 16)).bit_count()


def error_level_analysis(
    path: str | Path, quality: int = 90, out_path: str | Path | None = None
) -> dict[str, Any]:
    """Re-save as JPEG and measure the difference (heuristic only).

    Regions edited and re-saved at a different compression level can stand out.
    Results on already heavily-compressed or non-JPEG images are unreliable.
    """
    with Image.open(path) as image:
        original = image.convert("RGB")
        source_format = image.format
    buffer = io.BytesIO()
    original.save(buffer, "JPEG", quality=quality)
    buffer.seek(0)
    with Image.open(buffer) as resaved:
        diff = ImageChops.difference(original, resaved.convert("RGB"))
    extrema = diff.getextrema()
    max_diff = max(high for _, high in extrema)
    mean_diff = sum(ImageStat.Stat(diff).mean) / 3
    if out_path:
        scale = 255.0 / max(max_diff, 1)
        ImageEnhance.Brightness(diff).enhance(scale).save(out_path)
    return {
        "quality": quality,
        "max_difference": max_diff,
        "mean_difference": round(mean_diff, 3),
        "source_format": source_format,
        "reliable": source_format == "JPEG",
        "heatmap": str(out_path) if out_path else None,
    }


def reverse_search_links(image_url: str) -> dict[str, str]:
    """Manual reverse-image-search links for a *publicly reachable* image URL."""
    encoded = quote(image_url, safe="")
    return {
        "Google Lens": f"https://lens.google.com/uploadbyurl?url={encoded}",
        "TinEye": f"https://tineye.com/search?url={encoded}",
        "Yandex": f"https://yandex.com/images/search?rpt=imageview&url={encoded}",
    }


def analyze_image(path: str | Path, ela_out: str | Path | None = None) -> dict[str, Any]:
    """Run the full image workflow and return a JSON-friendly report."""
    path = Path(path)
    with Image.open(path) as image:
        info = {"format": image.format, "width": image.width, "height": image.height, "mode": image.mode}
    metadata = extract_exif(path)
    return {
        "file": {"name": path.name, "bytes": path.stat().st_size, **info},
        "hashes": {
            **file_hashes(path),
            "average_hash": average_hash(path),
            "difference_hash": difference_hash(path),
        },
        "exif": metadata["exif"],
        "gps_raw": metadata["gps"],
        "gps": gps_to_decimal(metadata["gps"]),
        "findings": assess_metadata(metadata["exif"], metadata["gps"], info["format"]),
        "ela": error_level_analysis(path, out_path=ela_out),
    }
