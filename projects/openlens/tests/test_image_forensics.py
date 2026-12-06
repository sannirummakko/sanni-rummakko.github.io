import pytest
from PIL import Image

from openlens.modules import image_forensics as imf


def _make_jpeg(path, *, gps=True, software="Adobe Photoshop 25.0", color=(180, 60, 60)):
    image = Image.new("RGB", (64, 64), color)
    for x in range(64):  # add structure so hashes are meaningful
        for y in range(0, 64, 8):
            image.putpixel((x, y), (255, 255, 255))
    exif = Image.Exif()
    exif[0x0131] = software                      # Software
    exif[0x0132] = "2026:05:01 12:30:00"         # DateTime (modified)
    ifd = exif.get_ifd(0x8769)
    ifd[0x9003] = "2026:05:01 10:00:00"          # DateTimeOriginal
    if gps:
        gps_ifd = exif.get_ifd(0x8825)
        gps_ifd[1] = "N"
        gps_ifd[2] = (61.0, 29.0, 54.0)
        gps_ifd[3] = "E"
        gps_ifd[4] = (23.0, 45.0, 36.0)
    image.save(path, "JPEG", exif=exif, quality=95)


def test_exif_gps_and_findings(tmp_path):
    path = tmp_path / "a.jpg"
    _make_jpeg(path)
    data = imf.extract_exif(path)
    assert data["exif"]["Software"].startswith("Adobe Photoshop")
    gps = imf.gps_to_decimal(data["gps"])
    assert gps["lat"] == pytest.approx(61.498333, abs=1e-5)
    assert gps["lon"] == pytest.approx(23.76, abs=1e-5)
    findings = imf.assess_metadata(data["exif"], data["gps"], "JPEG")
    text = " ".join(f["finding"] for f in findings)
    assert "image editor" in text
    assert "after capture time" in text
    assert "GPS coordinates" in text


def test_southern_western_hemisphere_signs():
    gps = {"GPSLatitude": [10, 0, 0], "GPSLatitudeRef": "S", "GPSLongitude": [20, 30, 0], "GPSLongitudeRef": "W"}
    result = imf.gps_to_decimal(gps)
    assert result["lat"] == -10.0 and result["lon"] == -20.5
    assert imf.gps_to_decimal({}) is None
    assert imf.gps_to_decimal({**gps, "GPSLatitude": [95, 0, 0]}) is None


def test_stripped_image_reports_missing_exif(tmp_path):
    path = tmp_path / "plain.png"
    Image.new("RGB", (32, 32), "white").save(path)
    data = imf.extract_exif(path)
    findings = imf.assess_metadata(data["exif"], data["gps"], "PNG")
    assert any("No EXIF" in f["finding"] for f in findings)


def test_hashes_and_hamming(tmp_path):
    a, b, c = tmp_path / "a.jpg", tmp_path / "b.jpg", tmp_path / "c.png"
    _make_jpeg(a)
    Image.open(a).resize((128, 128)).save(b, "JPEG", quality=70)  # resized + recompressed copy
    pattern = Image.new("L", (64, 64))
    pattern.putdata([255 if (x // 8 + y // 8) % 2 == 0 else 0 for y in range(64) for x in range(64)])
    pattern.save(c)

    assert imf.hamming(imf.average_hash(a), imf.average_hash(a)) == 0
    assert imf.hamming(imf.average_hash(a), imf.average_hash(b)) <= 8
    assert imf.hamming(imf.average_hash(a), imf.average_hash(c)) > 8
    assert len(imf.difference_hash(a)) == 16
    hashes = imf.file_hashes(a)
    assert len(hashes["sha256"]) == 64 and len(hashes["md5"]) == 32


def test_error_level_analysis_and_full_report(tmp_path):
    path = tmp_path / "a.jpg"
    _make_jpeg(path)
    heatmap = tmp_path / "ela.png"
    report = imf.analyze_image(path, ela_out=heatmap)
    assert heatmap.exists()
    assert report["ela"]["reliable"] is True
    assert report["file"]["format"] == "JPEG"
    assert report["gps"]["map_url"].startswith("https://www.openstreetmap.org/")


def test_reverse_search_links_encode_url():
    links = imf.reverse_search_links("https://example.com/a b.jpg?x=1&y=2")
    assert all("%3A%2F%2F" in url for url in links.values())
    assert set(links) == {"Google Lens", "TinEye", "Yandex"}
