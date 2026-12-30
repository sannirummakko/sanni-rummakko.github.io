"""SecureCase: locally hosted security incident case management."""
from datetime import datetime, timedelta, timezone
from functools import wraps
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import secrets

import click
from flask import (
    Flask, flash, g, jsonify, redirect, render_template, request, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from . import db, services as svc

SESSION_HOURS = 8
IMPORT_BYTES = 256 * 1024
DUMMY_HASH = generate_password_hash(secrets.token_hex(32))


def token_hash(token):
    return sha256(token.encode()).hexdigest()


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECURECASE_SECRET_KEY", ""),
        DATABASE=os.environ.get("SECURECASE_DATABASE", str(Path(app.instance_path) / "securecase.sqlite")),
        SESSION_COOKIE_NAME="securecase_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=os.environ.get("SECURECASE_COOKIE_SECURE") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSION_HOURS),
        SESSION_REFRESH_EACH_REQUEST=False,
        MAX_CONTENT_LENGTH=512 * 1024,
        MAX_FORM_MEMORY_SIZE=300 * 1024,
        MAX_FORM_PARTS=20,
        TRUSTED_HOSTS=["127.0.0.1", "localhost"],
    )
    if test_config:
        app.config.update(test_config)
    if not isinstance(app.config["SECRET_KEY"], str) or len(app.config["SECRET_KEY"]) < 32:
        raise RuntimeError("Set SECURECASE_SECRET_KEY to a random string of at least 32 characters.")
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(db.close_db)
    with app.app_context():
        db.init_db()

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals.update(
        csrf_token=csrf_token, severities=svc.SEVERITIES, statuses=svc.STATUSES,
        roles=svc.ROLES, transitions=svc.TRANSITIONS,
    )

    @app.before_request
    def load_user_and_check_csrf():
        g.user = None
        if request.endpoint == "static":
            return
        token = session.get("auth")
        if isinstance(token, str):
            g.user = db.get_db().execute(
                """SELECT u.id,u.username,u.role FROM sessions s JOIN users u ON u.id=s.user_id
                   WHERE s.token_hash=? AND s.expires_at>?""",
                (token_hash(token), svc.now()),
            ).fetchone()
            if g.user is None:
                session.clear()
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
            expected = session.get("csrf")
            if not isinstance(provided, str) or not isinstance(expected, str) or not hmac.compare_digest(provided, expected):
                raise svc.Problem("Invalid or missing CSRF token.", 400)

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'none'; style-src 'self'; "
            "img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    def api_request():
        return request.path.startswith("/api/")

    def require_role(*allowed):
        def decorate(fn):
            @wraps(fn)
            def wrapped(*args, **kwargs):
                if g.user is None:
                    if api_request():
                        raise svc.Problem("Authentication required.", 401)
                    return redirect(url_for("login"))
                if allowed and g.user["role"] not in allowed:
                    raise svc.Problem("You do not have permission for this action.", 403)
                return fn(*args, **kwargs)
            return wrapped
        return decorate

    can_write = require_role("admin", "analyst")
    authenticated = require_role()
    admin_only = require_role("admin")

    @app.errorhandler(svc.Problem)
    def handle_problem(error):
        if api_request():
            return jsonify(error=error.message), error.status
        return render_template("error.html", message=error.message, code=error.status), error.status

    @app.errorhandler(404)
    def missing(_error):
        return handle_problem(svc.Problem("Page not found.", 404))

    @app.errorhandler(413)
    def too_large(_error):
        return handle_problem(svc.Problem("Request is too large.", 413))

    @app.errorhandler(405)
    def unsupported_method(_error):
        return handle_problem(svc.Problem("Method not allowed.", 405))

    def json_body():
        try:
            payload = request.get_json(silent=True)
        except RecursionError:
            raise svc.Problem("JSON nesting depth is too large.") from None
        if not isinstance(payload, dict):
            raise svc.Problem("Expected a JSON object with Content-Type application/json.")
        return payload

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user is not None:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            return render_template("login.html")
        username = request.form.get("username", "").strip().lower()[:40]
        password = request.form.get("password", "")
        address = (request.remote_addr or "local")[:64]
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat(timespec="seconds")
        # Serialize the check and failed-attempt record, avoiding a concurrent bypass.
        # Direct peer address only; do not trust attacker-controlled forwarding headers.
        with db.write_transaction() as conn:
            conn.execute("DELETE FROM login_attempts WHERE attempted_at<?", (cutoff,))
            conn.execute("DELETE FROM sessions WHERE expires_at<=?", (svc.now(),))
            pair = conn.execute("SELECT COUNT(*) FROM login_attempts WHERE address=? AND username=?", (address, username)).fetchone()[0]
            total = conn.execute("SELECT COUNT(*) FROM login_attempts WHERE address=?", (address,)).fetchone()[0]
            if pair >= 5 or total >= 30:
                flash("Too many login attempts. Try again later.", "error")
                return render_template("login.html"), 429
            user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            valid = 1 <= len(password) <= 128 and check_password_hash(user["password_hash"] if user else DUMMY_HASH, password)
            if not valid or user is None:
                conn.execute("INSERT INTO login_attempts(username,address,attempted_at) VALUES(?,?,?)",
                             (username, address, svc.now()))
                flash("Invalid username or password.", "error")
                return render_template("login.html"), 401
            conn.execute("DELETE FROM login_attempts WHERE address=? AND username=?", (address, username))
            token = secrets.token_urlsafe(32)
            expiration = (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)).isoformat(timespec="seconds")
            conn.execute("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)",
                         (token_hash(token), user["id"], expiration))
            svc.audit(conn, user["id"], "login", "User signed in.")
        session.clear()
        session.permanent = True
        session["auth"] = token
        csrf_token()
        return redirect(url_for("dashboard"))

    @app.post("/logout")
    @authenticated
    def logout():
        with db.write_transaction() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(session["auth"]),))
            svc.audit(conn, g.user["id"], "logout", "User signed out.")
        session.clear()
        return redirect(url_for("login"))

    def filters():
        return {key: request.args.get(key, "") for key in ("status", "severity", "query")}

    def public_user():
        return dict(g.user)

    @app.get("/")
    @authenticated
    def dashboard():
        filter_values = filters()
        page = svc.positive_int(request.args.get("page", "1"), "page", maximum=100000)
        rows, total = svc.list_cases(**filter_values, limit=25, offset=(page - 1) * 25)
        return render_template("dashboard.html", cases=rows, total=total, page=page,
                               stats=svc.stats(), filters=filter_values)

    @app.route("/cases/new", methods=["GET", "POST"])
    @can_write
    def new_case():
        if request.method == "POST":
            case_id = svc.create_case(g.user["id"], request.form.to_dict())
            flash("Case created.", "success")
            return redirect(url_for("case_detail", case_id=case_id))
        return render_template("new_case.html", assignees=svc.assignees())

    @app.get("/cases/<int:case_id>")
    @authenticated
    def case_detail(case_id):
        return render_template("case.html", case=svc.fetch_case(case_id),
                               history=svc.case_audit(case_id), assignees=svc.assignees())

    @app.post("/cases/<int:case_id>/edit")
    @can_write
    def edit(case_id):
        svc.update_case(g.user["id"], case_id, request.form.to_dict())
        flash("Case saved.", "success")
        return redirect(url_for("case_detail", case_id=case_id))

    @app.post("/cases/<int:case_id>/status")
    @can_write
    def status(case_id):
        svc.change_status(g.user["id"], case_id, request.form.to_dict())
        return redirect(url_for("case_detail", case_id=case_id))

    @app.post("/cases/<int:case_id>/notes")
    @can_write
    def notes(case_id):
        svc.add_note(g.user["id"], case_id, request.form.to_dict())
        return redirect(url_for("case_detail", case_id=case_id))

    @app.route("/import", methods=["GET", "POST"])
    @can_write
    def import_report():
        if request.method == "GET":
            return render_template("import.html")
        file = request.files.get("report")
        if file is None:
            raise svc.Problem("Select an AuthWatch JSON report.")
        raw = file.stream.read(IMPORT_BYTES + 1)
        if len(raw) > IMPORT_BYTES:
            raise svc.Problem("Report exceeds 256 KiB.", 413)
        try:
            report = json.loads(raw)
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise svc.Problem("Invalid JSON report.") from None
        outcome = svc.import_alerts(g.user["id"], report)
        flash(f"Imported {outcome['created']} cases; skipped {outcome['duplicates']} duplicates.", "success")
        return redirect(url_for("dashboard"))

    @app.route("/users", methods=["GET", "POST"])
    @admin_only
    def users():
        if request.method == "POST":
            svc.create_user(request.form.get("username"), request.form.get("password"), request.form.get("role"), g.user["id"])
            flash("User created.", "success")
            return redirect(url_for("users"))
        rows = db.get_db().execute("SELECT id,username,role,created_at FROM users ORDER BY username").fetchall()
        activity = db.get_db().execute(
            """SELECT a.action,a.detail,a.created_at,u.username FROM audit a JOIN users u ON a.actor_id=u.id
               WHERE a.case_id IS NULL ORDER BY a.id DESC LIMIT 50"""
        ).fetchall()
        return render_template("users.html", users=rows, activity=activity)

    @app.get("/api/csrf")
    @authenticated
    def api_csrf():
        return jsonify(csrf_token=csrf_token(), user=public_user())

    @app.get("/api/cases")
    @authenticated
    def api_cases():
        limit = svc.positive_int(request.args.get("limit", "25"), "limit", maximum=100)
        page = svc.positive_int(request.args.get("page", "1"), "page", maximum=100000)
        rows, total = svc.list_cases(**filters(), limit=limit, offset=(page - 1) * limit)
        return jsonify(items=[dict(row) for row in rows], total=total, page=page, limit=limit)

    @app.post("/api/cases")
    @can_write
    def api_create():
        case_id = svc.create_case(g.user["id"], json_body())
        return jsonify(dict(svc.fetch_case(case_id))), 201

    @app.get("/api/cases/<int:case_id>")
    @authenticated
    def api_case(case_id):
        return jsonify(case=dict(svc.fetch_case(case_id)), audit=[dict(row) for row in svc.case_audit(case_id)])

    @app.patch("/api/cases/<int:case_id>")
    @can_write
    def api_edit(case_id):
        svc.update_case(g.user["id"], case_id, json_body())
        return jsonify(dict(svc.fetch_case(case_id)))

    @app.post("/api/cases/<int:case_id>/status")
    @can_write
    def api_status(case_id):
        svc.change_status(g.user["id"], case_id, json_body())
        return jsonify(dict(svc.fetch_case(case_id)))

    @app.post("/api/cases/<int:case_id>/notes")
    @can_write
    def api_note(case_id):
        svc.add_note(g.user["id"], case_id, json_body())
        return jsonify(dict(svc.fetch_case(case_id))), 201

    @app.post("/api/import/authwatch")
    @can_write
    def api_import():
        if (request.content_length is not None and request.content_length > IMPORT_BYTES) or len(request.get_data(cache=True)) > IMPORT_BYTES:
            raise svc.Problem("Report exceeds 256 KiB.", 413)
        return jsonify(svc.import_alerts(g.user["id"], json_body())), 201

    @app.get("/api/stats")
    @authenticated
    def api_stats():
        return jsonify(svc.stats())

    @app.cli.command("create-user")
    @click.argument("username")
    @click.option("--role", type=click.Choice(svc.ROLES), default="admin")
    @click.password_option()
    def cli_create_user(username, role, password):
        """Create a user without placing a plaintext password in the repo."""
        try:
            svc.create_user(username, password, role)
        except svc.Problem as error:
            raise click.ClickException(error.message) from None
        click.echo(f"Created {username} ({role}).")

    @app.cli.command("seed-demo")
    @click.argument("username")
    def cli_seed_demo(username):
        """Load a small synthetic investigation queue once."""
        with db.write_transaction() as conn:
            user = conn.execute("SELECT id FROM users WHERE username=? AND role IN ('admin','analyst')", (username,)).fetchone()
            if not user:
                raise click.ClickException("Create an admin or analyst first.")
            if conn.execute("SELECT id FROM cases WHERE source='sample' LIMIT 1").fetchone():
                raise click.ClickException("Demo cases already exist.")
            actor = user["id"]
            for title, description, severity, state, note in SAMPLE_CASES:
                cid = svc._insert_case(conn, actor, (title, description, severity, actor), source="sample")
                if state != "open":
                    conn.execute("UPDATE cases SET status=?,version=2 WHERE id=?", (state, cid))
                    svc.audit(conn, actor, "status_changed", f"open → {state}: {note}", cid)
        click.echo("Loaded synthetic incident cases.")

    return app


SAMPLE_CASES = [
    ("SSH login after multiple failures", "Synthetic SSH alert: a successful login followed repeated failures against the same test account. Verify the authorised source and account activity.", "critical", "investigating", "Reviewing authentication events."),
    ("Suspicious email attachment", "Synthetic phishing report from a training mailbox. Investigate sender details and attachment metadata without opening the file.", "high", "open", ""),
    ("Unusual outbound DNS queries", "Synthetic network monitoring event. Compare destinations and query volume against the expected host baseline.", "medium", "contained", "Test endpoint isolated in the lab."),
    ("Endpoint patch verification", "Synthetic follow-up case. Confirm that the test workstation applied the approved security updates.", "low", "resolved", "Lab patch installation verified."),
]
