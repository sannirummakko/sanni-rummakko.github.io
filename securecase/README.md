# SecureCase — security incident management

Local full-stack portfolio project for managing security investigations from alert to documented resolution.

**[Read-only browser preview](https://sannirummakko.github.io/sanni-rummakko.github.io/securecase/preview/)** · [AuthWatch](https://github.com/sannirummakko/authwatch)

The static preview uses the same Flask/Jinja templates rendered with synthetic records; it has no authentication or write operations. Run the application locally to create users, change cases, import reports and explore the JSON API.

## Features

- Search, filter and prioritise cases by status and severity, assign analysts, and add investigation notes.
- Explicit lifecycle: open → investigating → contained → resolved → closed, with allowed alternative paths and reopen.
- Admin, analyst and read-only viewer roles, enforced by the server.
- Reviewable, append-only case audit records; status changes require a rationale.
- Optimistic version checks stop stale case edits from silently overwriting each other.
- Import the [AuthWatch browser demo](https://sannirummakko.github.io/sanni-rummakko.github.io/#authwatch-demo) JSON report; validation, UTC normalisation and duplicate detection.
- Server-rendered, accessible dashboard and a JSON API sharing domain rules.

## Quick start (Python 3.11+)

From the portfolio repository:

```bash
cd securecase
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
export SECURECASE_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"

# The password is prompted interactively, never stored in the repository.
flask --app securecase create-user admin --role admin
flask --app securecase create-user analyst --role analyst
flask --app securecase create-user viewer --role viewer
flask --app securecase seed-demo analyst
python -m securecase
```

Open **http://127.0.0.1:8001** and sign in with an account you created. The database is in `instance/securecase.sqlite` (ignored by Git). The secret should be kept outside source control and reused for a local instance; generating a new secret invalidates existing cookies.

To try the integration, export an AuthWatch JSON report from the portfolio demo, then choose **Import** and upload it. Alternatively, upload `examples/authwatch-report.json`. Selecting it again should import zero new cases and skip duplicates. Only anonymised or synthetic test data should be used.

### Docker (optional)

```bash
cp .env.example .env
# Put a securely generated random secret into SECURECASE_SECRET_KEY in .env.
docker compose build
docker compose run --rm app flask --app securecase create-user admin --role admin
docker compose run --rm app flask --app securecase seed-demo admin
docker compose up
```

The bind address is loopback-only on the host. The container runs as a non-root user and persists the DB in a named volume. Docker commands are supplied for local use; the container itself has not been run in the current development environment.

## Architecture

```text
Browser (Jinja HTML/forms) / session-authenticated JSON API
                         │
              Flask routes / role + CSRF checks
                         │
                 Domain services
         validation · lifecycle · deduplication
                         │
                SQLite transactions
                    ┌────┴────┐
                   cases    append-only audit
                         users / sessions
```

- `securecase/__init__.py`: application factory, HTTP routes, request security, CLI.
- `securecase/services.py`: validation, incident transitions, atomic edits, AuthWatch import.
- `securecase/db.py`: schema, parameterised SQLite connections, transactions.
- `securecase/templates/` and `securecase/static/`: real dashboard, account management and forms.
- `tests/`: automated application, access-control and integration tests.
- `generate_preview.py` / `preview/`: generated read-only synthetic showcase, never a live backend.

## Roles

| Operation | Viewer | Analyst | Admin |
|---|---|---|---|
| View and filter cases; view case audit | Yes | Yes | Yes |
| Create/edit, assign, transition and add notes | No | Yes | Yes |
| Import AuthWatch reports | No | Yes | Yes |
| Create users; view account activity | No | No | Yes |

## JSON API

All endpoints require a valid session. Authenticate using the local UI; clients using cookie sessions fetch the CSRF token from `GET /api/csrf` and send `X-CSRF-Token` with changes.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/csrf` | Session user and CSRF token |
| GET | `/api/cases` | Filter and page cases (status, severity, query, page, limit) |
| POST | `/api/cases` | Create case |
| GET | `/api/cases/<id>` | Case and history |
| PATCH | `/api/cases/<id>` | Edit title, description, severity and assignee; requires current version |
| POST | `/api/cases/<id>/status` | Change status, rationale and current version |
| POST | `/api/cases/<id>/notes` | Add investigation note |
| POST | `/api/import/authwatch` | Import an alerts/items JSON report |
| GET | `/api/stats` | Dashboard counts |

Example create payload:

```json
{"title":"Unexpected SSH sign-in","description":"Review the synthetic alert.","severity":"high","assigned_to":null}
```

An update uses the same fields plus the current `version` from the case response. A stale version returns 409. All failed validations return a clear error without performing the requested mutation.

## AuthWatch import

Supported input: the portfolio's downloaded report containing an `alerts` array, or an `items` array in the same alert shape. Each alert must provide a recognised AuthWatch rule, severity, source IP, timezone-aware first/last timestamps, event count and optional usernames. The current Python AuthWatch API may return naive timestamps; add the known source timezone explicitly before importing rather than guessing it. Direct live API polling is not implemented.

Alerts are validated before any write. The uniqueness key hashes normalised rule, IP and first/last timestamps, so re-importing the same alert (even with different timezone offsets) is harmless. Raw log lines are not persisted by the integration. A case is an investigation lead, not proof of compromise.

## Testing

```bash
python -m pytest -q
python generate_preview.py
```

The tests cover session revocation, password hashing, CSRF, read-only and analyst permissions, account management, lockouts, case creation and edits, stale updates, lifecycle and audit, query validation, HTML escaping, report validation/deduplication (including timezone normalisation), uploads and demo seeding.

## Security scope and limitations

Local portfolio application, not a production incident management service. Passwords are hashed with Werkzeug's scrypt; server-side session tokens are hashed in the database and revoked on logout. The app uses CSRF checks, escaped Jinja output, parameterised SQL, bounded inputs, same-origin CSP, strict SameSite and HttpOnly cookies, and simple login throttling. Secure cookies can be enabled for an HTTPS setup. Requests are restricted to localhost hostnames by default.

Audit rows cannot be updated/deleted through the application or ordinary SQL operations due to triggers. This is not cryptographic or external tamper-evidence; an administrator with filesystem or schema access could alter the database. All authenticated roles have access to all case data by design. No external identity provider, MFA, case-level tenancy, password recovery, retention policy, encrypted database, production WSGI server or TLS provisioning is implemented. Do not expose the development server publicly or use it for real incident data. Docker and security controls are not substitutes for independent security review.
