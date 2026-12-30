"""Generate read-only synthetic portfolio pages using the real Flask templates."""
import json
from pathlib import Path
import secrets
import shutil
import tempfile

from flask import render_template

from securecase import create_app
from securecase import services as svc


def main():
    root = Path(__file__).resolve().parent
    destination = root / "preview"
    destination.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        app = create_app({"SECRET_KEY": secrets.token_hex(32), "DATABASE": str(Path(tmp) / "preview.sqlite")})
        with app.app_context():
            actor = svc.create_user("demo-analyst", secrets.token_hex(24), "analyst")
        result = app.test_cli_runner().invoke(args=["seed-demo", "demo-analyst"])
        if result.exit_code != 0:
            raise RuntimeError(result.output)
        with app.test_request_context("/"):
            report = json.loads((root / "examples/authwatch-report.json").read_text())
            svc.import_alerts(actor, report)
            rows, total = svc.list_cases()
            (destination / "index.html").write_text(
                render_template("dashboard.html", preview=True, cases=rows, total=total,
                                page=1, stats=svc.stats(), filters={}), encoding="utf-8"
            )
            for row in rows:
                case_id = row["id"]
                (destination / f"case-{case_id}.html").write_text(
                    render_template("case.html", preview=True, case=svc.fetch_case(case_id),
                                    history=svc.case_audit(case_id)), encoding="utf-8"
                )
    shutil.copyfile(root / "securecase/static/app.css", destination / "app.css")
    print(f"Generated {total} synthetic case previews.")


if __name__ == "__main__":
    main()
