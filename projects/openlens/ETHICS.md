# Ethics and Responsible Use

OpenLens is built for **defensive, journalistic and educational** research. By
using it you agree to the rules below. They are also design constraints: the
code enforces what it can.

## Scope rules

1. **Public sources only.** The tool reads data that is openly published. It
   does not bypass authentication, scrape behind logins or use leaked data.
2. **Organisations, not private individuals.** Do not use OpenLens to build a
   profile of a private person. The organisation module queries legal-entity
   registries only; the image module intentionally contains no face
   recognition or person-identification features.
3. **Authorisation for active checks.** Passive collection is the default.
   Anything that sends traffic to the target (`--active`) requires
   `--authorized`, which is your confirmation that you own the asset or have
   written permission to assess it.
4. **Respect the sources.** The HTTP client rate-limits per host, caches
   responses and identifies itself through `OPENLENS_CONTACT`. Do not remove
   these safeguards.
5. **Handle indicators safely.** Network indicators are defanged in reports so
   nobody clicks a live malicious link by accident.

## Findings

- Report leads as **leads**. State confidence and what would change your mind.
- Do not publish vulnerabilities or exposed assets of third parties. Use
  coordinated disclosure (contact the owner, or a national CERT such as
  NCSC-FI) first.
- Do not present metadata or ELA output as proof of authenticity or forgery.

## Legal note

Laws on computer misuse, data protection (including GDPR) and unauthorised
access differ by country. You are responsible for staying within them. This
document is not legal advice.
