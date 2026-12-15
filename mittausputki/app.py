"""Suostumusta kunnioittava tapahtumakeräin.
Aja: python app.py  ja avaa http://127.0.0.1:8000/?utm_source=google"""
import html, json, re, sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EVENTS = {"page_view", "quote_start", "quote_request"}
SAFE = re.compile(r"[a-z0-9_-]{1,36}")
REPORT_SQL = """
SELECT channel, visits, started, requests,
       ROUND(100.0 * requests / NULLIF(visits, 0), 1) AS conversion
FROM (SELECT channel,
        SUM(event = 'page_view') AS visits,
        SUM(event = 'quote_start') AS started,
        SUM(event = 'quote_request') AS requests
      FROM events GROUP BY channel)
ORDER BY requests DESC
"""
SHOP = """<!doctype html><html lang="fi"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Saunademo</title>
<body style="font-family:system-ui;max-width:34rem;margin:2rem auto;padding:0 1rem">
<h1>Saunademo (keksitty yritys)</h1>
<p>Saako käyntiäsi mitata? <button id="yes">Salli</button> <button id="no">Hylkää</button></p>
<p><button id="start">Aloita tarjouspyyntö</button> <button id="send">Lähetä tarjouspyyntö</button></p>
<pre id="log"></pre><a href="/report">Raportti</a>
<script>
let consent = false;
const channel = (new URLSearchParams(location.search).get('utm_source') || 'direct').toLowerCase();
const session = Math.random().toString(36).slice(2, 12);
async function track(event) {
  if (!consent) { log.textContent += event + ': ei lähetetty\\n'; return; }
  const r = await fetch('/collect', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({event, channel, session, consent})});
  log.textContent += event + ': ' + (r.status === 204 ? 'tallennettu' : 'ohitettu') + '\\n';
}
yes.onclick = () => { consent = true; track('page_view'); };
no.onclick = () => { consent = false; };
start.onclick = () => track('quote_start');
send.onclick = () => track('quote_request');
</script>"""

def connect(path="events.db"):
    db = sqlite3.connect(path)
    db.execute("""CREATE TABLE IF NOT EXISTS events(
        ts TEXT DEFAULT CURRENT_TIMESTAMP, session TEXT, channel TEXT, event TEXT,
        UNIQUE(session, event))""")
    return db

def collect(db, data):
    """Tallentaa vain, jos suostumus on annettu ja kentät ovat kelvollisia."""
    if not isinstance(data, dict) or data.get("consent") is not True:
        return False
    event, session, channel = (str(data.get(k, "")) for k in ("event", "session", "channel"))
    if event not in EVENTS or not SAFE.fullmatch(session) or not SAFE.fullmatch(channel):
        return False
    with db:
        cur = db.execute("INSERT OR IGNORE INTO events(session, channel, event) VALUES(?,?,?)",
                         (session, channel, event))
    return cur.rowcount == 1

def report(db):
    rows = "".join("<tr>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in row) + "</tr>"
                   for row in db.execute(REPORT_SQL))
    return ("<meta charset='utf-8'><h1>Suppilo kanavittain</h1><table border=1 cellpadding=6>"
            "<tr><th>Kanava</th><th>Käynnit</th><th>Aloitukset</th><th>Pyynnöt</th><th>Konversio %</th></tr>"
            + rows + "</table><p><a href='/'>Takaisin</a></p>")

class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body=""):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass  # ei IP-osoitteita lokiin

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self.reply(200, SHOP)
        elif path == "/report":
            db = connect()
            self.reply(200, report(db))
            db.close()
        else:
            self.reply(404)

    def do_POST(self):
        if self.path != "/collect":
            return self.reply(404)
        if self.headers.get("Content-Type") != "application/json":
            return self.reply(415)
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= 1000:
                raise ValueError
            data = json.loads(self.rfile.read(size))
        except ValueError:
            return self.reply(400)
        db = connect()
        stored = collect(db, data)
        db.close()
        self.reply(204 if stored else 202)

if __name__ == "__main__":
    print("http://127.0.0.1:8000/?utm_source=google")
    ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
