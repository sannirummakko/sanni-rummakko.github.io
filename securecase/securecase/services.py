"""Domain rules shared by the HTML application and JSON API."""
from datetime import datetime, timezone
from hashlib import sha256
import ipaddress
import json
import re
import sqlite3

from werkzeug.security import generate_password_hash

from .db import get_db, write_transaction

SEVERITIES = ("low", "medium", "high", "critical")
STATUSES = ("open", "investigating", "contained", "resolved", "closed")
ROLES = ("admin", "analyst", "viewer")
TRANSITIONS = {
    "open": ("investigating", "closed"),
    "investigating": ("contained", "resolved", "closed"),
    "contained": ("investigating", "resolved"),
    "resolved": ("investigating", "closed"),
    "closed": ("investigating",),
}
AUTHWATCH_RULES = {
    "ssh_brute_force": "Repeated SSH login failures",
    "ssh_password_spray": "SSH password spray pattern",
    "ssh_success_after_failures": "SSH login after repeated failures",
}


class Problem(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def clean_text(value, name, minimum, maximum):
    if not isinstance(value, str):
        raise Problem(f"{name} must be text.")
    value = value.strip()
    if not minimum <= len(value) <= maximum or "\x00" in value:
        raise Problem(f"{name} must contain {minimum}–{maximum} characters.")
    return value


def choice(value, options, name):
    if not isinstance(value, str) or value not in options:
        raise Problem(f"Invalid {name}.")
    return value


def positive_int(value, name, *, maximum=2**31 - 1):
    if isinstance(value, bool):
        raise Problem(f"Invalid {name}.")
    if isinstance(value, str):
        if not re.fullmatch(r"[0-9]{1,10}", value):
            raise Problem(f"Invalid {name}.")
        value = int(value)
    if not isinstance(value, int) or not 1 <= value <= maximum:
        raise Problem(f"Invalid {name}.")
    return value


def audit(db, actor, action, detail, case_id=None):
    db.execute(
        "INSERT INTO audit(case_id,actor_id,action,detail,created_at) VALUES(?,?,?,?,?)",
        (case_id, actor, action, detail, now()),
    )


def create_user(username, password, role, actor=None):
    username = clean_text(username, "Username", 3, 40).lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{2,39}", username):
        raise Problem("Use letters a–z, digits, dot, underscore or hyphen.")
    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        raise Problem("Password must contain 12–128 characters.")
    choice(role, ROLES, "role")
    password_hash = generate_password_hash(password)
    try:
        with write_transaction() as db:
            user_id = db.execute(
                "INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                (username, password_hash, role, now()),
            ).lastrowid
            audit(db, actor or user_id, "user_created", f"Created {username} ({role}).")
            return user_id
    except sqlite3.IntegrityError:
        raise Problem("Username already exists.", 409) from None


def assignee(db, value):
    if value in ("", None):
        return None
    user_id = positive_int(value, "assignee")
    if not db.execute("SELECT id FROM users WHERE id=? AND role IN ('admin','analyst')", (user_id,)).fetchone():
        raise Problem("Select an admin or analyst.")
    return user_id


def assignees():
    return get_db().execute(
        "SELECT id,username FROM users WHERE role IN ('admin','analyst') ORDER BY username"
    ).fetchall()


def case_values(db, payload):
    if not isinstance(payload, dict):
        raise Problem("Expected an object.")
    return (
        clean_text(payload.get("title"), "Title", 3, 120),
        clean_text(payload.get("description"), "Description", 5, 6000),
        choice(payload.get("severity"), SEVERITIES, "severity"),
        assignee(db, payload.get("assigned_to")),
    )


def _insert_case(db, actor, values, *, source="manual", external_id=None, audit_detail=None):
    timestamp = now()
    case_id = db.execute(
        """INSERT INTO cases(title,description,severity,assigned_to,created_by,created_at,updated_at,source,external_id)
           VALUES(?,?,?,?,?,?,?,?,?)""",
        (*values, actor, timestamp, timestamp, source, external_id),
    ).lastrowid
    audit(db, actor, "case_created", audit_detail or f"Created case ({values[2]} severity).", case_id)
    return case_id


def create_case(actor, payload):
    with write_transaction() as db:
        return _insert_case(db, actor, case_values(db, payload))


def fetch_case(case_id, db=None):
    db = db or get_db()
    row = db.execute(
        """SELECT c.*, assigned.username AS assignee, creator.username AS creator
           FROM cases c LEFT JOIN users assigned ON assigned.id=c.assigned_to
           JOIN users creator ON creator.id=c.created_by WHERE c.id=?""",
        (case_id,),
    ).fetchone()
    if row is None:
        raise Problem("Case not found.", 404)
    return row


def case_audit(case_id):
    fetch_case(case_id)
    return get_db().execute(
        """SELECT a.id,a.action,a.detail,a.created_at,u.username
           FROM audit a JOIN users u ON a.actor_id=u.id WHERE a.case_id=? ORDER BY a.id DESC""",
        (case_id,),
    ).fetchall()


def list_cases(status="", severity="", query="", limit=100, offset=0):
    params, where = [], []
    if status:
        where.append("c.status=?")
        params.append(choice(status, STATUSES, "status"))
    if severity:
        where.append("c.severity=?")
        params.append(choice(severity, SEVERITIES, "severity"))
    if query:
        query = clean_text(query, "Search", 1, 120)
        where.append("(instr(lower(c.title),lower(?))>0 OR instr(lower(c.description),lower(?))>0)")
        params.extend([query, query])
    predicate = (" WHERE " + " AND ".join(where)) if where else ""
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM cases c" + predicate, params).fetchone()[0]
    rows = db.execute(
        """SELECT c.id,c.title,c.severity,c.status,c.source,c.updated_at,u.username AS assignee
           FROM cases c LEFT JOIN users u ON c.assigned_to=u.id""" + predicate +
        """ ORDER BY CASE c.status WHEN 'closed' THEN 1 ELSE 0 END,
           CASE c.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC,
           c.updated_at DESC,c.id DESC LIMIT ? OFFSET ?""",
        [*params, limit, offset],
    ).fetchall()
    return rows, total


def stats():
    db = get_db()
    counts = {s: 0 for s in STATUSES}
    for row in db.execute("SELECT status,COUNT(*) AS n FROM cases GROUP BY status"):
        counts[row["status"]] = row["n"]
    severities = {s: 0 for s in SEVERITIES}
    for row in db.execute("SELECT severity,COUNT(*) AS n FROM cases WHERE status NOT IN ('closed','resolved') GROUP BY severity"):
        severities[row["severity"]] = row["n"]
    return {"total": sum(counts.values()), "active": sum(severities.values()),
            "urgent": severities["critical"] + severities["high"], "counts": counts, "severity": severities}


def _version(row, value):
    if positive_int(value, "version") != row["version"]:
        raise Problem("Case was changed by another action. Refresh and try again.", 409)


def update_case(actor, case_id, payload):
    with write_transaction() as db:
        row = fetch_case(case_id, db)
        _version(row, payload.get("version"))
        values = case_values(db, payload)
        old = tuple(row[k] for k in ("title", "description", "severity", "assigned_to"))
        if values == old:
            return
        names = [name for name, a, b in zip(("title", "description", "severity", "assignee"), old, values) if a != b]
        db.execute(
            """UPDATE cases SET title=?,description=?,severity=?,assigned_to=?,updated_at=?,version=version+1 WHERE id=?""",
            (*values, now(), case_id),
        )
        changes = "Updated " + ", ".join(names) + "."
        if row["severity"] != values[2]:
            changes += f" Severity {row['severity']} → {values[2]}."
        if row["assigned_to"] != values[3]:
            changes += f" Assignment #{row['assigned_to'] or 'none'} → #{values[3] or 'none'}."
        audit(db, actor, "case_updated", changes, case_id)


def change_status(actor, case_id, payload):
    with write_transaction() as db:
        row = fetch_case(case_id, db)
        _version(row, payload.get("version"))
        next_status = choice(payload.get("status"), STATUSES, "status")
        if next_status not in TRANSITIONS[row["status"]]:
            raise Problem("This status transition is not allowed.", 409)
        note = clean_text(payload.get("note", ""), "Investigation note", 5, 2000)
        db.execute("UPDATE cases SET status=?,updated_at=?,version=version+1 WHERE id=?", (next_status, now(), case_id))
        audit(db, actor, "status_changed", f"{row['status']} → {next_status}: {note}", case_id)


def add_note(actor, case_id, payload):
    note = clean_text(payload.get("note"), "Note", 5, 2000)
    with write_transaction() as db:
        fetch_case(case_id, db)
        db.execute("UPDATE cases SET updated_at=?,version=version+1 WHERE id=?", (now(), case_id))
        audit(db, actor, "note_added", note, case_id)


def _utc(value):
    if not isinstance(value, str) or len(value) > 40:
        raise Problem("Invalid AuthWatch timestamp.")
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        # AuthWatch's current API stores naive timestamps. The import requires UTC
        # explicitly rather than silently assuming the source machine's timezone.
        if dt.tzinfo is None:
            raise ValueError
        return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except (ValueError, OverflowError):
        raise Problem("AuthWatch timestamps must include an explicit timezone.") from None


def _normalise_alert(alert):
    if not isinstance(alert, dict):
        raise Problem("Each alert must be an object.")
    rule = choice(alert.get("rule"), AUTHWATCH_RULES, "AuthWatch rule")
    severity = alert.get("severity")
    severity = choice(severity.lower() if isinstance(severity, str) else severity, SEVERITIES, "severity")
    try:
        ip_text = alert.get("source_ip")
        if not isinstance(ip_text, str) or len(ip_text) > 64 or "%" in ip_text:
            raise ValueError
        address = str(ipaddress.ip_address(ip_text))
    except ValueError:
        raise Problem("Invalid source IP.") from None
    first, last = _utc(alert.get("first_seen")), _utc(alert.get("last_seen"))
    if first > last:
        raise Problem("Alert first_seen must not be after last_seen.")
    count = positive_int(alert.get("event_count"), "event count", maximum=1000000)
    users = alert.get("usernames", [])
    if not isinstance(users, list) or len(users) > 50:
        raise Problem("Invalid usernames list (maximum 50).")
    users = sorted({clean_text(user, "Account name", 1, 128) for user in users})
    fingerprint = sha256(json.dumps([rule, address, first, last], separators=(",", ":")).encode()).hexdigest()
    title = f"{AUTHWATCH_RULES[rule]} · {address}"
    description = (
        f"Imported AuthWatch alert (investigation lead, not confirmed compromise).\n"
        f"Rule: {rule}\nSource IP: {address}\nFirst seen: {first}\nLast seen: {last}\n"
        f"Event count: {count}\nAccounts: {', '.join(users) or 'not supplied'}\n"
        "Verify the source and user context before taking containment action."
    )
    if len(description) > 6000:
        raise Problem("Alert summary exceeds the case description limit.")
    return fingerprint, (title, description, severity, None)


def import_alerts(actor, report):
    if not isinstance(report, dict):
        raise Problem("Expected an AuthWatch JSON object.")
    alerts = report.get("alerts", report.get("items"))
    if not isinstance(alerts, list) or not 1 <= len(alerts) <= 100:
        raise Problem("Expected 1–100 alerts in an alerts or items array.")
    prepared = [_normalise_alert(alert) for alert in alerts]
    created, duplicates = [], 0
    with write_transaction() as db:
        for fingerprint, values in prepared:
            if db.execute("SELECT id FROM cases WHERE external_id=?", (fingerprint,)).fetchone():
                duplicates += 1
                continue
            created.append(_insert_case(
                db, actor, values, source="authwatch", external_id=fingerprint,
                audit_detail="Imported AuthWatch alert; evidence fields normalised to UTC.",
            ))
    return {"created": len(created), "duplicates": duplicates, "case_ids": created}
