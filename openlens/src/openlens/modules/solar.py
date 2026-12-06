"""Sun position and shadow geometry for chronolocation.

Implements the NOAA solar position algorithm (accurate to roughly 0.01 degrees
for modern dates, atmospheric refraction ignored). Used to test whether the
shadows in an image are consistent with a claimed place and time, or to
narrow down *when* a photo could have been taken at a known place.
"""

from __future__ import annotations

import math
from datetime import date, datetime, timedelta, timezone


def _to_utc(when: datetime) -> datetime:
    return when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when.astimezone(timezone.utc)


def solar_position(lat: float, lon: float, when: datetime) -> tuple[float, float]:
    """Return ``(elevation_deg, azimuth_deg)``; azimuth is clockwise from true north.

    ``lon`` is positive east. Naive datetimes are treated as UTC.
    """
    when = _to_utc(when)
    jd = (when - datetime(2000, 1, 1, 12, tzinfo=timezone.utc)).total_seconds() / 86400 + 2451545.0
    t = (jd - 2451545.0) / 36525.0

    l0 = (280.46646 + t * (36000.76983 + t * 0.0003032)) % 360
    m = 357.52911 + t * (35999.05029 - 0.0001537 * t)
    e = 0.016708634 - t * (0.000042037 + 0.0000001267 * t)
    m_rad = math.radians(m)
    c = (
        math.sin(m_rad) * (1.914602 - t * (0.004817 + 0.000014 * t))
        + math.sin(2 * m_rad) * (0.019993 - 0.000101 * t)
        + math.sin(3 * m_rad) * 0.000289
    )
    true_long = l0 + c
    omega = 125.04 - 1934.136 * t
    apparent_long = true_long - 0.00569 - 0.00478 * math.sin(math.radians(omega))
    eps0 = 23 + (26 + (21.448 - t * (46.815 + t * (0.00059 - t * 0.001813))) / 60) / 60
    eps = eps0 + 0.00256 * math.cos(math.radians(omega))

    decl = math.asin(math.sin(math.radians(eps)) * math.sin(math.radians(apparent_long)))

    y = math.tan(math.radians(eps) / 2) ** 2
    l0_rad = math.radians(l0)
    eq_time = 4 * math.degrees(
        y * math.sin(2 * l0_rad)
        - 2 * e * math.sin(m_rad)
        + 4 * e * y * math.sin(m_rad) * math.cos(2 * l0_rad)
        - 0.5 * y * y * math.sin(4 * l0_rad)
        - 1.25 * e * e * math.sin(2 * m_rad)
    )

    minutes = when.hour * 60 + when.minute + when.second / 60
    true_solar_time = (minutes + eq_time + 4 * lon) % 1440
    hour_angle = math.radians(true_solar_time / 4 - 180)

    lat_rad = math.radians(lat)
    cos_zenith = math.sin(lat_rad) * math.sin(decl) + math.cos(lat_rad) * math.cos(decl) * math.cos(hour_angle)
    zenith = math.acos(max(-1.0, min(1.0, cos_zenith)))
    elevation = 90 - math.degrees(zenith)

    sin_zenith = math.sin(zenith)
    if sin_zenith < 1e-9 or abs(math.cos(lat_rad)) < 1e-9:
        azimuth = 180.0
    else:
        cos_az = (math.sin(lat_rad) * math.cos(zenith) - math.sin(decl)) / (math.cos(lat_rad) * sin_zenith)
        az = math.degrees(math.acos(max(-1.0, min(1.0, cos_az))))
        azimuth = (az + 180) % 360 if math.degrees(hour_angle) > 0 else (540 - az) % 360
    return elevation, azimuth


def shadow_bearing(azimuth: float) -> float:
    """Shadows point directly away from the sun."""
    return (azimuth + 180) % 360


def shadow_length(object_height: float, elevation_deg: float) -> float | None:
    """Length of the shadow cast by an object; None if the sun is below the horizon."""
    if elevation_deg <= 0:
        return None
    return object_height / math.tan(math.radians(elevation_deg))


def elevation_from_shadow(object_height: float, shadow_len: float) -> float:
    """Sun elevation implied by an object and its measured shadow."""
    return math.degrees(math.atan2(object_height, shadow_len))


def plausible_times(
    lat: float,
    lon: float,
    day: date,
    observed_elevation: float,
    tolerance: float = 2.0,
    step_minutes: int = 1,
) -> list[dict[str, float | str]]:
    """UTC times on ``day`` at which the sun elevation matches an observation.

    Elevation alone gives a morning and an afternoon solution; use the shadow
    direction (see :func:`shadow_bearing`) to choose between them.
    """
    start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    matches: list[dict[str, float | str]] = []
    for step in range(0, 24 * 60, step_minutes):
        moment = start + timedelta(minutes=step)
        elevation, azimuth = solar_position(lat, lon, moment)
        if abs(elevation - observed_elevation) <= tolerance:
            matches.append({
                "utc": moment.isoformat(timespec="minutes"),
                "elevation": round(elevation, 2),
                "azimuth": round(azimuth, 1),
                "shadow_bearing": round(shadow_bearing(azimuth), 1),
            })
    return matches


def solar_noon(lat: float, lon: float, day: date) -> datetime:
    """UTC time of maximum sun elevation (minute resolution)."""
    start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    best = max(
        (start + timedelta(minutes=m) for m in range(24 * 60)),
        key=lambda moment: solar_position(lat, lon, moment)[0],
    )
    return best
