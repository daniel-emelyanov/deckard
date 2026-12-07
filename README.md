<p align="center">
  <img src="deckard.svg" alt="Deckard" width="100%" />
</p>

# Deckard: rule-based phishing email detector

I named this project after Rick Deckard, the protagonist of Philip K. Dick’s Do Androids Dream of Electric Sheep? In the
novel, Deckard looks for subtle clues to identify androids that pass as human. I saw a parallel in phishing detection.
A convincing email can look like it came from someone you trust, and the clues can be easy to miss, like a reply address
that points to a different domain or a link whose destination differs from its label.
Deckard checks for those clues and shows you what it found.

Deckard scans an email file (`.eml` with headers, or `.txt` with only the body), runs 48
deterministic rules in six analyzers, and prints whether the email is likely phishing together
with the indicators it found. A small web UI uploads a file, shows the result and keeps a scan history.

It is static analysis: links are never opened, attachments are never extracted or executed,
nothing is looked up on the network. A finding is a signal, not proof.

> Status: assignment part 1 (detector + UI + Gmail add-on) is done and tested locally.
> Part 2: deployed to AWS with Terraform on 2026-12-07 (eu-north-1), and the smoke tests pass.
> The failover, cache and performance demos are still to do. See "Cloud status".

## Quick start

Tested only on Python 3.14 (Windows). The code uses 3.10+ syntax.

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements-dev.txt      # Linux/macOS: .venv/bin/python
```

Command line (the "script" from the assignment):

```bash
python -m deckard tests/samples/phishing.eml          # human-readable summary
python -m deckard tests/samples/phishing.eml --json   # full report as JSON
```

Web UI and JSON API:

```bash
uvicorn deckard.web:app --port 8000
# open http://localhost:8000
```

| Endpoint | Purpose |
|---|---|
| `GET /` | upload form + recent scans |
| `POST /scan` | form upload (`file`), HTML result |
| `GET /history` | scan history page |
| `POST /api/scan` | multipart upload (`file`), returns `{"report": ..., "sender_history": ...}` |
| `GET /api/history?limit=50` | history as JSON (anonymous, or the signed-in owner's) |
| `GET /health` | liveness for the load balancer |
| `GET/POST /login`, `POST /logout` | owner sign-in (session cookie) |
| `GET /report/<scan_id>` | a stored report, owner only (sign-in redirect if needed) |
| `POST /api/gmail/scan` | Gmail add-on: raw MIME or reduced fields, bearer add-on key |

Environment: `DECKARD_DB_PATH` (SQLite file, default `deckard_history.db`).
Cloud only (set by the EC2 bootstrap, never needed locally): `DECKARD_DB_HOST/PORT/NAME/USER/PASSWORD`
(PostgreSQL instead of SQLite, TLS `verify-full` with `certs/rds-global-bundle.pem`),
`DECKARD_CACHE_HOST/PORT/USER/PASSWORD` (Valkey result cache, TLS), `DECKARD_INSTANCE_ID` (log field).
Optional, for the owner history and the Gmail add-on: `DECKARD_OWNER_KEY`, `DECKARD_ADDON_KEY`
(16+ characters each; without them those features are off), `DECKARD_OWNER_ID` (default `owner`),
`DECKARD_COOKIE_SECURE=0` only for plain-http local testing.
Anonymous uploads work exactly as before and never see the owner's scans.

Tests:

```bash
python -m pytest -q
node --test "gmail-addon/tests/*.test.mjs"   # Gmail add-on (Node 18+, no npm packages)
```

## Example output

```
Verdict:    PHISHING
Risk level: CRITICAL  (score 46/100, weighted_scoring)
Sender:     service@paypa1.com
Subject:    URGENT: Your account has been suspended
Data:       sufficient

Detected indicators (16):
  [SND-007] Domain Typosquatting (+4, high)
      domain: paypa1.com - close to brand domain paypal.com (edit distance 1)
  [AUTH-003] DMARC Failure (+8, high)
      dmarc_results: fail - DMARC did not pass
  [URL-002] Link Text Mismatch (+4, high)
      url: https://www.paypal.com/signin -> http://192.0.2.10/paypal/login - text shows paypal.com, link goes to 192.0.2.10
  [ATT-002] Double Extension (+5, critical)
      filename: invoice.pdf.exe - looks like .pdf but is .exe
  ...
```

## How it works

```
file bytes -> parser.parse_email -> ParsedEmail -> engine.analyze (6 analyzers, 48 rules)
           -> scoring.assess_risk -> DetectionReport -> CLI text / JSON / HTML
```

| File | Role |
|---|---|
| `deckard/models.py` | all dataclasses and enums (ParsedEmail, RuleEvaluation, DetectionReport, ...) |
| `deckard/parser.py` | bytes -> ParsedEmail (stdlib `email`); plain text vs message; trusted auth header |
| `deckard/links.py` | HTML -> text and `<a href>` anchors, URL extraction (text only) |
| `deckard/brands.py` | brand data, Public Suffix List, edit distance, leet/homoglyph normalization |
| `deckard/analyzers/*.py` | one module per analyzer; each exposes `ANALYZER` and `RULES` |
| `deckard/engine.py` | the one loop that runs every rule, turns exceptions into ERROR, builds the report |
| `deckard/scoring.py` | weights, thresholds, override, policy validation, data sufficiency |
| `deckard/history.py` | scan history (SQLite) |
| `deckard/web.py` | FastAPI app, upload limits, security headers |
| `deckard/templates/`, `deckard/static/` | server-rendered UI: base layout, scan page, report, history; one CSS file, one small JS file (drag-and-drop, loading state) |
| `deckard/cli.py` | command line |
| `deckard/auth.py`, `deckard/gmail.py` | owner sign-in / add-on key; Gmail add-on input and card summary |
| `gmail-addon/` | the Gmail add-on (Apps Script). Setup, scopes and demo: [gmail-addon/README.md](gmail-addon/README.md) |
| `deckard/data/*.json` | brands, content patterns, extensions, shorteners, malicious list, thresholds |

### Indicators (assignment -> rules)

| Assignment indicator | Rules |
|---|---|
| Suspicious links | URL-001..007: local malicious list, link text vs target, lookalike domain, many domains, bare IP, punycode, shortener |
| Spoofed sender | SND-001..010: brand impersonation, display name mismatch, embedded address, character substitution, spacing, Reply-To, typosquatting, homoglyphs, deceptive subdomain, invisible chars |
| Suspicious wording | CNT-001..011: urgency, threats, credential request, financial request, reward, secrecy, authority, capitals, punctuation, obfuscated keywords, sensitive info |
| Attachment analysis | ATT-001..006 (metadata only): dangerous extension, double extension, MIME mismatch, archive, macro, filename obfuscation |
| (extra) | AUTH-001..006 (SPF/DKIM/DMARC results from a trusted server), HDR-001..008 (header structure) |
| Risk scoring | below |
| History of actions | every scan is stored as a summary; UI shows history and how often the same sender was seen/flagged |

Full rule list and weights: [docs/RULES.md](docs/RULES.md). Thresholds and choices: [docs/DECISIONS.md](docs/DECISIONS.md).

### Scoring

- Score = sum of weights of unique MATCHED rules (weights total 100; per analyzer 25/23/20/17/9/6).
- 0-9 LOW / likely legitimate, 10-24 MEDIUM / suspicious, 25-44 HIGH / phishing, 45-100 CRITICAL / phishing.
- URL-001 (known malicious URL) forces CRITICAL / phishing; the score is kept.
- Every rule reports one of: matched, not_matched, not_applicable, undetermined, error.
  All 48 always appear in the report.
- **Data sufficiency** (sufficient / limited / insufficient) says how much could be checked. It never
  changes the decision, but the UI and CLI warn when it is not sufficient, e.g. for a plain-text
  file (no sender, header or authentication data), where a low score does not mean "safe".

The weights and thresholds are an initial heuristic calibration, not probabilities.

## Security of the app itself

The input is hostile, so:
- upload limit 1 MiB (checked from `Content-Length` and while reading), only `.txt`/`.eml`;
- the file is processed in memory and never saved; attachment bytes are never decoded;
- URLs are never opened; in the UI they are plain escaped text, never links;
- Jinja autoescaping + strict Content-Security-Policy, `nosniff`, no referrer, no framing;
- logs carry scan id, size, verdict and score only, never email content; rule errors keep only
  the exception type;
- history uses parameterized SQL and stores only a truncated summary.

## Limitations (honest list)

- **URL-001** uses a local list that holds only synthetic test entries (`*.test`, `*.invalid`).
  No real threat intelligence is bundled; on real email this rule will practically never fire.
- **Authentication** rules trust only the topmost `Authentication-Results` header from a configured
  server (default `mx.google.com`). Emails exported from other providers give UNDETERMINED.
  A forged top header in an uploaded file cannot be detected.
- Brand list is small (12 brands) and illustrative; typosquat/lookalike checks only cover them.
- Content patterns are English only.
- HDR-006 compares the Date to the scan time when there is no Received header, so the result of an old
  hand-made file can change with time only in the "future date" direction.
- No machine learning, no reputation or DNS lookups, no sandboxing: by design.
- History is SQLite locally; the RDS PostgreSQL path is part of stage 5 and not written yet.

## Cloud status

Design: [docs/CLOUD_ARCHITECTURE_SPECIFICATION_FIXED.md](docs/CLOUD_ARCHITECTURE_SPECIFICATION_FIXED.md).
Deployment sequence: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). Decisions C1-C20: [docs/DECISIONS.md](docs/DECISIONS.md).

CloudFront (HTTPS) -> ALB (CloudFront prefix list + secret header) -> 2 x EC2 t3.micro in two
AZs (Docker, image from ECR) -> RDS PostgreSQL 16 (private, TLS) and ElastiCache Valkey
Serverless (private, TLS + RBAC). Secrets Manager, SSM Session Manager (no SSH), CloudWatch
(JSON app logs, agent RAM/disk metrics, 10 alarms, SNS, `Deckard-Overview` dashboard).

Verified locally: Python tests (including PostgreSQL 16 and Valkey 8 in containers), Gmail add-on
tests, Docker image smoke tests (SQLite mode, and cloud mode against local PostgreSQL/Valkey),
`terraform fmt` and `terraform validate`.
Verified on AWS (2026-12-07): both targets healthy in two AZs, CloudFront HTTPS and the
HTTP->HTTPS redirect, direct ALB access blocked, a synthetic scan persisted in RDS history with
its JSON events in CloudWatch Logs, all 10 alarms OK, and no Terraform drift. Details are in
DEPLOYMENT.md "Status". Not verified yet: failover, cache hit/fallback on AWS, owner flow, live
Gmail, performance measurements, and `terraform destroy`.

```bash
# real-backend tests (local containers): see the header of tests/test_cloud.py
DECKARD_TEST_PG_HOST=127.0.0.1 DECKARD_TEST_PG_PORT=55432 DECKARD_TEST_CACHE_HOST=127.0.0.1 DECKARD_TEST_CACHE_PORT=56379 python -m pytest -q tests/test_cloud.py
```

## Not done yet

Pending verification on AWS (each needs explicit approval; steps in
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) step 6):

- Failover: stop one EC2, watch the target alarm, scan through the surviving target, restart.
- Cache on AWS: a hit on a repeated scan, fallback when the cache is unreachable, and
  performance measured with and without the cache.
- Owner flow: sign in, then reach `/report/<id>` through both targets and after one instance stops.
- Live Gmail: install the add-on test deployment against the CloudFront URL. Whether Gmail
  returns the original MIME under the action scope is still open; see
  [gmail-addon/README.md](gmail-addon/README.md).

Also open: screenshots for the submission, `terraform destroy` with cleanup verification,
and the private GitHub repository (needs approval to push).

## Test data

All test emails are synthetic and use reserved names (`.example`, `.test`, `.invalid`, TEST-NET IPs).
Samples: `tests/samples/` (benign, suspicious, phishing, plain text, malformed, empty).
