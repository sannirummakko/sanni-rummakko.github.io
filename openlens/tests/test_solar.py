from datetime import date, datetime, timedelta, timezone

import pytest

from openlens.modules import solar

UTC = timezone.utc


def test_equator_equinox_sun_is_nearly_overhead():
    # Equinox 2026 is around 14:46 UTC on 20 March; at lon 0 the sun is overhead near noon.
    noon = solar.solar_noon(0.0, 0.0, date(2026, 3, 20))
    elevation, _ = solar.solar_position(0.0, 0.0, noon)
    assert elevation > 85


def test_tampere_winter_solstice_noon_elevation():
    # 90 - latitude - 23.44 = about 5 degrees
    lat, lon = 61.4978, 23.7610
    noon = solar.solar_noon(lat, lon, date(2026, 12, 21))
    elevation, azimuth = solar.solar_position(lat, lon, noon)
    assert 4.0 < elevation < 6.5
    assert azimuth == pytest.approx(180, abs=3)  # due south at solar noon
    # solar noon at 23.76 E is roughly 10:25 UTC
    assert 10 <= noon.hour <= 10 and 15 <= noon.minute <= 35


def test_midnight_sun_below_horizon_in_helsinki_december():
    elevation, _ = solar.solar_position(60.17, 24.94, datetime(2026, 12, 21, 0, 0, tzinfo=UTC))
    assert elevation < -30


def test_morning_sun_is_in_the_east_and_afternoon_in_the_west():
    lat, lon = 48.8566, 2.3522  # Paris
    _, morning = solar.solar_position(lat, lon, datetime(2026, 6, 21, 6, 0, tzinfo=UTC))
    _, afternoon = solar.solar_position(lat, lon, datetime(2026, 6, 21, 16, 0, tzinfo=UTC))
    assert 60 < morning < 120
    assert 240 < afternoon < 300


def test_naive_datetimes_are_treated_as_utc_and_offsets_converted():
    naive = solar.solar_position(10, 10, datetime(2026, 6, 1, 12, 0))
    aware = solar.solar_position(10, 10, datetime(2026, 6, 1, 15, 0, tzinfo=timezone(timedelta(hours=3))))
    assert naive == pytest.approx(aware)


def test_shadow_geometry_round_trip():
    assert solar.shadow_length(2.0, 45) == pytest.approx(2.0)
    assert solar.shadow_length(2.0, -5) is None
    assert solar.elevation_from_shadow(1.0, 1.0) == pytest.approx(45)
    assert solar.shadow_bearing(90) == 270
    assert solar.shadow_bearing(270) == 90


def test_plausible_times_finds_morning_and_afternoon_solutions():
    lat, lon = 48.8566, 2.3522
    matches = solar.plausible_times(lat, lon, date(2026, 6, 21), observed_elevation=40, tolerance=0.5)
    assert matches
    azimuths = [m["azimuth"] for m in matches]
    assert min(azimuths) < 180 < max(azimuths)  # one solution each side of noon


def test_plausible_times_empty_when_inconsistent():
    # 70 degrees elevation never happens in Tampere in December
    assert solar.plausible_times(61.5, 23.76, date(2026, 12, 21), 70, tolerance=1) == []
