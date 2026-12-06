# Methodology

OpenLens follows the classic **intelligence cycle** so results stay
reproducible and reviewable.

1. **Direction**: write the question down before touching a tool.
2. **Collection**: gather from named, public sources. Keep raw data.
3. **Processing**: normalise (dates, names, hashes) and de-duplicate.
4. **Analysis**: compare sources, test alternatives, state confidence.
5. **Dissemination**: report findings with sources, limits and next steps.

## Source and information grading

Grade each source and each claim separately (Admiralty / NATO system).

| Source reliability | Meaning | Information credibility | Meaning |
|---|---|---|---|
| A | Completely reliable | 1 | Confirmed by other sources |
| B | Usually reliable | 2 | Probably true |
| C | Fairly reliable | 3 | Possibly true |
| D | Not usually reliable | 4 | Doubtful |
| E | Unreliable | 5 | Improbable |
| F | Cannot be judged | 6 | Cannot be judged |

Example: a CT-log hostname is `A2` evidence that a certificate was issued for
that name, but only `C3` evidence that the host is currently live.

## Per-module workflow

### Attack surface
1. Confirm authorisation or that the domain is yours / a public test target.
2. Collect names from CT logs; record the query time.
3. Classify hostnames, then manually review the "interesting" ones.
4. Only with authorisation: resolve, then check headers.
5. Report an inventory plus prioritised hardening advice, not exploits.

### Threat intelligence
1. Define the audience (e.g. a Microsoft-heavy environment).
2. Filter KEV by vendor, check recency, enrich with EPSS.
3. Prioritise: known ransomware use, high EPSS, internet-facing product.
4. Extract IOCs from vendor advisories with `ioc`; defang before sharing.

### Organisation research
1. Search the legal name; confirm the match using country, city and legal form.
2. Validate identifiers offline (`validate`) to catch typos and fakes.
3. Follow direct-parent links; record when the registry was last updated.
4. Corroborate with a second registry before drawing ownership conclusions.

### Image verification
1. Preserve the original file and record SHA-256 before any processing.
2. Read metadata; note missing or inconsistent fields.
3. Run reverse image search (manual) for earlier appearances.
4. Compare perceptual hashes against candidate originals.
5. Check shadows with `sun` / `sunmatch` against the claimed place and date.
6. Geolocate from visual features (signs, terrain, architecture) and
   cross-check with satellite or street-level imagery.
7. Treat ELA as a pointer to regions worth a closer look, never as proof.

## Confidence language

Use consistent wording: *almost certain*, *likely*, *roughly even chance*,
*unlikely*, *remote*. Always add what evidence supports the judgement and what
is missing.

## Reproducibility checklist

- [ ] Question and scope written down
- [ ] Tool version and command line recorded (`openlens --version`)
- [ ] Raw outputs saved (`--format json`)
- [ ] Timestamps in UTC
- [ ] Limitations stated
