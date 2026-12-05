# Decisions

Open points from PLAN.md / RULES.md and how they were settled. Simplest defensible option each time.
Rule IDs, names and weights are exactly as in RULES.md.

## Input and parsing

| # | Decision | Why |
|---|---|---|
| D1 | A file is parsed as a message if its first line is a header line and the header block contains a known header (From, Subject, Received, ...). Otherwise all of it is the body. The extension (.txt/.eml) does not decide. | People save raw emails as .txt too. The content is what matters. |
| D2 | Plain text: `sender`, `authentication`, `headers` are `None` with a reason; attachments `[]` (a plain text has no MIME parts). Plain text that contains `<html`, `<body` or `<a ` is read as HTML so link text can be compared. | PLAN.md: those rules must be UNDETERMINED, not MATCHED. |
| D3 | **Extraction failure marking**: `ParsedEmail.unavailable: dict[section, reason]`. Each section is extracted in its own try/except; on failure the section is `None` and the reason is `"extraction failed: <ExceptionType>"`. Rules for that section return UNDETERMINED with that reason. | One flat dict is the simplest explicit marker. Only the exception type is stored so email text never leaks into reports or logs. |
| D4 | **From with several mailboxes / several From headers**: the first mailbox with an `@` is used. Duplicate From headers are reported by HDR-002. **From that cannot be parsed**: the sender section exists but `address` is `None`; rules that need the domain are UNDETERMINED. | Simple, and the anomaly itself is still visible through the header rules. |
| D5 | Encoding: try UTF-8, fall back to Latin-1 (never fails). The stdlib `email` package with `policy.default` decodes RFC 2047 headers. | Standard library only. |
| D6 | Registered domain via the `publicsuffixlist` package (bundled offline copy of the Public Suffix List, includes private suffixes such as github.io). IP hosts have no registered domain. | RULES.md forbids "last two labels". The library never downloads at runtime. |
| D7 | Empty input (no subject and no body): content rules NOT_APPLICABLE. | Needed for "empty input = 0, LOW, INSUFFICIENT" (NOT_MATCHED would make it LIMITED). |

## Rules: thresholds and data (all in `deckard/data/*.json`)

| Value | Choice |
|---|---|
| Typosquat edit distance (SND-007, URL-003) | Optimal string alignment distance on the registered domain label (without public suffix). Labels < 5 chars are skipped (short names collide by chance). Max distance 1, or 2 for labels of 8+ chars. Same label with another suffix (paypal.co) = distance 0 and counts. |
| Brand detection | Keyword as a whole token, or as a substring only for keywords of 6+ chars ("chase" must not match "purchase"). 12 illustrative brands in `brands.json`. |
| URL-004 | 5 or more unique registered domains. |
| CNT-008 | At least 30 letters and >= 30% uppercase. |
| CNT-009 | 5+ "!" in total, or a run of 3+ of "!"/"?". |
| CNT-010 | Keyword list in `content_patterns.json`. A word counts only if it contains a substitution char (0,1,3,4,5,7,@,$,|,!) or letter-by-letter separators (p.a.s.s), or is a spaced-out run (p a s s). "sign-in"/"log-in" therefore do not count. |
| Content phrases | English regexes per rule in `content_patterns.json`. |
| HDR-006 | Date later than the topmost Received time (or scan time if there is no Received) by more than 24 h. Unparseable Date = UNDETERMINED (no Date at all = NOT_APPLICABLE; HDR-001 covers it). |
| HDR-007 | A Received header without a parseable date, or a hop that is more than 60 min older than the hop below it (headers are prepended, so time should not increase downwards). No Received headers = NOT_APPLICABLE. |
| HDR-002 | Single-instance list from RFC 5322 3.6: Date, From, Sender, Reply-To, To, Cc, Bcc, Message-ID, In-Reply-To, References, Subject. |
| HDR-003 | Python `email` header defects, excluding `ObsoleteHeaderDefect` and `NonASCIILocalPartDefect` (allowed legacy / internationalized syntax). |
| HDR-008 | Python MIME defects (no boundary, missing start/close boundary, ...) in any part, or multipart without MIME-Version. |
| SND-006 | Compared by registered domain, not full address (support@mail.x.com replying via help@x.com is fine). |
| ATT lists | `extensions.json`: dangerous (exe, scr, js, vbs, hta, lnk, html, ...), harmless decoys, archives/disk images, macro formats, extension -> accepted MIME types. `application/octet-stream` is always accepted for ATT-003. HTML attachments count as dangerous because they are a common credential-phishing carrier. |
| URL-001 | `malicious_urls.json` holds only synthetic entries on reserved TLDs (.test, .invalid). **No real threat data was invented.** In production this list would come from a real feed. |

## Authentication (RULES.md open decision)

- **Trusted source**: only the **topmost** `Authentication-Results` header, and only if its
  authserv-id is in `config.json -> trusted_authserv_ids` (default `["mx.google.com"]`).
  The receiving server prepends its header, so the topmost one is the last hop's verdict; anything
  below may have been written by the sender. If there is no header, or the topmost is not trusted,
  provenance cannot be established and all AUTH rules are UNDETERMINED.
- **Values**: fail / softfail / permerror = failure; pass / neutral / policy = not a failure;
  temperror = UNDETERMINED; none or absent = missing.
- **Several results for one method**: any pass wins (one valid DKIM signature is enough),
  otherwise any failure counts, otherwise temperror -> UNDETERMINED.
- Limitation: a user could upload a file whose top header is forged. Deckard analyzes what it is given;
  for an uploaded file this is the best available signal, and it is labelled as such.

## Severities (PLAN.md asked to propose; used as proposed, please review)

Severity is informational only and never changes the score.

| Severity | Rules |
|---|---|
| CRITICAL | URL-001, ATT-002 |
| HIGH | SND-001, SND-003, SND-004, SND-007, SND-008, SND-009, URL-002, URL-003, AUTH-003, ATT-001, ATT-006, CNT-003, CNT-011 |
| MEDIUM | SND-002, SND-010, URL-005, AUTH-001, AUTH-002, ATT-003, ATT-005, HDR-001, HDR-002, HDR-008, CNT-002, CNT-004, CNT-010 |
| LOW | everything else |

## Engine, scoring, app

| # | Decision | Why |
|---|---|---|
| E1 | Each analyzer module exposes `ANALYZER` and `RULES` (list of `Rule(id, name, severity, description, check)`). `engine.run_analyzer` is the one loop: it calls each check, turns exceptions into ERROR (keeping only the exception type), and builds `AnalyzerResult`. | One function per rule, one shared loop, no class hierarchy. |
| E2 | Weights live in `scoring.py`, not on the rule. `validate_policy` runs at import of `engine.py` and also checks the rule IDs of the ruleset equal the policy IDs, so the app does not start with a broken policy. | Policy and rules are reviewed separately. Fail fast. |
| E3 | PLAN.md's `RiskScorer` is the function `assess_risk(evaluations, policy)`. | Plain function, no state. |
| E4 | Analyzer status FAILED means "no rule could be decided" (e.g. Sender on plain text), not a crash. | Status rule from PLAN.md, kept literally. |
| E5 | `/health` does not touch the database. | If the DB goes down, a DB-checking health check would take every instance out of the ALB at once. History is optional for a scan; the app still scans. |
| E6 | Upload limit 1 MiB: rejected early from `Content-Length`, then again while reading (`read(limit + 1)`). Only `.txt` / `.eml`. The file is never written to disk by Deckard. | Hostile input. |
| E7 | Responses carry a strict CSP (`default-src 'none'; style-src 'self'`), nosniff, no-referrer, frame DENY. Jinja autoescaping; email URLs are shown as text, never as links. | Defence in depth against HTML in emails. |
| E8 | History stores a summary per scan (time, file name, sender, subject, score, verdict, triggering rules), truncated to 200 chars. Never the body. The result page shows how many times the same sender was scanned and flagged before. | Interpretation of "History Of Actions". |
| E9 | History is SQLite now. The PostgreSQL/RDS path is **not written yet** (stage 5), because it cannot be tested without a database. SQL is kept portable. | Do not ship untested code paths. |
| E10 | Dependencies: fastapi, uvicorn, jinja2, python-multipart (UI, required by the assignment), publicsuffixlist (RULES.md requires a PSL). Dev: pytest, httpx (TestClient). Everything else is stdlib. | Standard library first. |
