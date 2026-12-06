# Case Study: <title>

**Date:** <YYYY-MM-DD> **Module(s):** <surface | threat | org | image> **Tool version:** <openlens --version>

## 1. Question
One or two sentences. What did you want to find out, and why does it matter?

## 2. Scope and ethics
- Target and why it is a legitimate subject (own asset, public body, public-interest material)
- Authorisation or public-source basis
- What you deliberately did **not** do

## 3. Method
Commands run, in order, with the intelligence-cycle step each belongs to.

```bash
openlens ...
```

## 4. Findings
For each finding: statement, evidence (file/command output), source grade
(e.g. `B2`), and confidence (*likely*, *roughly even chance*, ...).

| # | Finding | Evidence | Grade | Confidence |
|---|---------|----------|-------|------------|
| 1 | | | | |

## 5. Alternative explanations
What else could explain the data? What did you test to rule it out?

## 6. Limitations
Data gaps, tool limits, time sensitivity.

## 7. Recommendations
Concrete, prioritised actions for the affected owner.

## 8. Reproducibility
Raw outputs in `examples/<case>/`, hashes of inputs, UTC timestamps.

---

### Case study ideas for this toolkit

1. **Attack surface of a university or municipality you are affiliated with**
   (with permission): how many non-production names exist in CT logs, and what
   do the issuer patterns say about certificate management?
2. **Six months of CISA KEV**: which vendors dominate, what share links to
   ransomware, and how well does EPSS agree with KEV inclusion?
3. **Ownership chain of a listed company** via GLEIF, cross-checked against its
   annual report.
4. **Verifying a public-interest photo** (e.g. from an archived news event):
   metadata, reverse search, shadow consistency and geolocation, ending with a
   clearly worded confidence statement.
