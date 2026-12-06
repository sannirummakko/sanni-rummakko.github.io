import json

from PIL import Image

from openlens import cli


def test_validate_command(capsys):
    assert cli.main(["validate", "ytunnus", "0112038-9"]) == 0
    assert "valid" in capsys.readouterr().out
    assert cli.main(["validate", "ytunnus", "0112038-1"]) == 1


def test_sun_command_outputs_markdown(capsys):
    code = cli.main(["sun", "--lat", "61.5", "--lon", "23.76", "--datetime", "2026-06-21T09:00:00+00:00"])
    out = capsys.readouterr().out
    assert code == 0
    assert "Sun elevation" in out and "Shadows point towards" in out


def test_sunmatch_inconsistent_returns_1(capsys):
    code = cli.main([
        "sunmatch", "--lat", "61.5", "--lon", "23.76", "--date", "2026-12-21",
        "--object-height", "10", "--shadow-length", "0.5",
    ])
    assert code == 1
    assert "inconsistent" in capsys.readouterr().out


def test_active_surface_requires_authorisation(capsys):
    assert cli.main(["surface", "example.com", "--active"]) == 2
    assert "--authorized" in capsys.readouterr().err


def test_invalid_domain_is_reported_not_raised(capsys):
    assert cli.main(["surface", "not a domain"]) == 1
    assert "error:" in capsys.readouterr().err


def test_ioc_command_from_file(tmp_path, capsys):
    sample = tmp_path / "report.txt"
    sample.write_text("C2 at hxxp://bad[.]example[.]org and 203.0.113.7")
    assert cli.main(["ioc", str(sample), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ipv4"] == ["203.0.113.7"]


def test_image_command_writes_report(tmp_path):
    image = tmp_path / "x.png"
    Image.new("RGB", (16, 16), "blue").save(image)
    out = tmp_path / "report.md"
    assert cli.main(["image", str(image), "--out", str(out)]) == 0
    assert "Image analysis: x.png" in out.read_text()
