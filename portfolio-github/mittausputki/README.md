# Mittausputki

Demokauppa → oma keräin (Python) → SQLite → suppiloraportti kanavittain.

    python app.py          # http://127.0.0.1:8000/?utm_source=google
    python -m unittest     # testit

- Tapahtumat tallennetaan vain suostumuksella, ilman evästeitä ja IP-osoitteita.
- Sama tapahtuma samalta istunnolta lasketaan kerran (deduplikointi).
- Syötteet validoidaan, SQL on parametroitu ja raportti escapetaan.

Rajaukset: paikallinen demo. Ei ole palvelinpuolen GTM, ei välitä konversioita
mainoskanaviin, eikä raportissa ole kirjautumista.

Tehty tekoälyä apuna käyttäen.
