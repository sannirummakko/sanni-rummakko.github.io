# OpenLens

A modular, **ethics-first OSINT toolkit** written in Python. It combines four
investigation workflows behind one command-line interface, uses only public
sources, and is built the way a production tool should be: typed, tested,
documented and safe by default.

| Module | Question it answers | Sources |
|---|---|---|
| `surface` | What does an organisation expose to the internet? | Certificate Transparency (crt.sh), optional DNS and HTTP headers |
| `threat` / `ioc` | Which vulnerabilities are exploited right now, and what are the indicators in this report? | CISA KEV, FIRST EPSS |
| `org` / `validate` | Who is this legal entity and who owns it? | GLEIF LEI index, offline Y-tunnus and LEI validation |
| `image` / `sun` / `sunmatch` | Is this image consistent with its claimed origin, place and time? | EXIF, perceptual hashes, ELA, NOAA solar geometry |

## Why this project exists

OSINT work is judged on **method**, not just on findings. OpenLens is designed
to show the parts of the craft that matter:

- **Source discipline**: every module names its sources and labels results as
  leads, not verdicts (see [docs/METHODOLOGY.md](docs/METHODOLOGY.md)).
- **Defensive scope**: nothing here targets private individuals. The
  organisation module only touches legal-entity registries, the image module has
  no face recognition, and active network checks need an explicit
  `--authorized` flag (see [ETHICS.md](ETHICS.md)).
- **Engineering quality**: stdlib-first HTTP layer with rate limiting, retries
  and caching; pure functions that are unit-tested offline; CI on every push.

## Quick start

```bash
git clone <your-repo-url> && cd openlens
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
export OPENLENS_CONTACT="you@example.com"   # identifies you to public APIs
pytest
```

### Examples

```bash
# 1. Passive attack-surface map of a domain you own or may assess
openlens surface example.org --out reports/surface.md
openlens surface example.org --resolve                  # + DNS resolution
openlens surface example.org --active --authorized      # + security-header review

# 2. Threat intelligence
openlens threat --days 30 --top 10 --epss --out reports/kev.md
openlens threat --vendor fortinet --format json
echo "C2 at hxxp://bad[.]example[.]org, 203.0.113.7" | openlens ioc -

# 3. Organisation research
openlens org "Nokia" --chain                            # search + ownership chain (Mermaid)
openlens validate ytunnus 0112038-9                     # offline checksum
openlens validate lei 5493001KJTIIGC8Y1R12

# 4. Image verification and chronolocation
openlens image photo.jpg --ela reports/ela.png --compare other.jpg
openlens sun --lat 61.4978 --lon 23.7610 --datetime 2026-06-21T09:00:00+03:00
openlens sunmatch --lat 61.4978 --lon 23.7610 --date 2026-09-01 \
                  --object-height 2.0 --shadow-length 3.1
```

## Architecture

```
src/openlens/
  http.py                  rate-limited, cached, retrying JSON client (stdlib only)
  report.py                Markdown renderers
  cli.py                   argparse front-end; thin wrappers around the modules
  modules/
    attack_surface.py      CT parsing, hostname classification, header grading
    threat_intel.py        KEV statistics, EPSS enrichment, defang/refang, IOC extraction
    org_research.py        GLEIF parsing, ownership chain, Mermaid export, ID validators
    image_forensics.py     EXIF/GPS, file + perceptual hashes, ELA, finding rules
    solar.py               NOAA sun position, shadow geometry, time matching
tests/                     47 offline tests using recorded fixtures and injected fetchers
```

Design choices worth noting:

- **Dependency injection for I/O.** Every network-facing function accepts a
  `fetch` callable, so the whole suite runs offline and deterministically.
- **Pure core, thin edges.** Parsing and analysis are pure functions; the CLI
  only wires them to I/O and formatting.
- **Safe by default.** Passive collection is the default. Active steps are
  opt-in, and `--active` is refused without `--authorized`.

## Verification status (please read)

- The 47 unit tests pass and run fully offline against fixtures.
- The live endpoints (crt.sh, CISA KEV, FIRST EPSS, GLEIF) were **not** called
  during the build because the sandbox had no outbound network access. The
  request formats follow each service's public documentation, but run each
  command once on your own machine, fix anything the live APIs surprise you
  with, and commit the generated reports to `examples/` as proof of work.
- The Y-tunnus and LEI validators and the solar-position code are checked
  against hand-computed values in the tests.

## Limitations

- crt.sh can be slow or rate-limited for large domains; use `--cache-dir`.
- Certificate Transparency shows *names that had certificates*, not every live
  host. Treat output as a starting inventory.
- ELA and metadata findings are heuristics. Social-media recompression
  destroys most signal. Always corroborate.
- Sun-position matching assumes level ground and ignores atmospheric
  refraction and terrain.

## Roadmap ideas

- Finnish trade-register adapter (PRH open data) alongside GLEIF
- Wayback Machine / archive comparison for claimed capture dates
- Maltego-style graph export (GraphML) for the organisation module
- Optional SQLite store to track attack-surface changes over time

## Using this as portfolio material

1. Run each module once on a **legitimate target** (your own domain, public
   vendors, public-interest images) and save the reports under `examples/`.
2. Write one case study per module from
   [docs/CASE_STUDY_TEMPLATE.md](docs/CASE_STUDY_TEMPLATE.md).
3. Pin the repo, link the case studies from your CV, and be ready to explain
   the ethics policy in an interview.

## License

MIT, see [LICENSE](LICENSE).
