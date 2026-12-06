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

## Web UI (redesign)

| # | Decision | Why |
|---|---|---|
| U1 | Server-rendered Jinja templates + one stylesheet (`static/style.css`) + one small script (`static/app.js`). No framework, no build step, no new dependency. | Easy to read and explain; nothing to install. |
| U2 | CSP gains exactly `img-src 'self'` (logo) and `script-src 'self'` (app.js). Still no `unsafe-inline`/`unsafe-eval`, so no inline script **or inline style attribute** can run, including anything that slipped into the page from an email. A test checks this. | The logo and drag-and-drop need it; everything else stays as strict as before. |
| U3 | The score gauge is inline SVG whose arc length is the SVG attribute `stroke-dasharray="<score> 100"` (with `pathLength="100"`), not a `style=` attribute. | Inline styles are blocked by the CSP; SVG presentation attributes are not. |
| U4 | `web.analyzer_view()` maps each analyzer to a display state: *Indicators found*, *No indicators*, *Nothing to check* (every rule NOT_APPLICABLE, e.g. no attachments), *Partial*, *No data* (FAILED: every rule UNDETERMINED, e.g. headers of a .txt file), *Error*. | An analyzer that could not look must never look "clean". Presentation only; the backend statuses are unchanged and shown in the full rule list. |
| U5 | `risk_tone()`: colour = risk level, except data sufficiency INSUFFICIENT is grey ("unknown"), and the report heading says "Insufficient data" while still showing the real engine verdict. | A zero score with no data is not a legitimate verdict. |
| U6 | Every colour has a text label next to it (badge text, status text, rule status in caps). | Never rely on colour alone. |
| U7 | Matched indicators are sorted by score contribution (largest first). Zero-weight matches are shown and marked "informational, adds no score". | Analysts read the strongest evidence first; nothing that matched is hidden. |
| U8 | `app.js` uses `textContent` only, checks extension/size before upload (the server checks again), keeps only the first dropped file, and blocks a file dropped outside the drop zone from being opened by the browser. Without JS the form still works. | Hostile input; progressive enhancement. |
| U9 | The "recent scans" table was removed from the scan page; it lives on the History page. | Keeps the entry page minimal. No data or behaviour was removed. |
| U10 | The header shows the sheep from the original logo by framing the same image file in a 40px box (overflow hidden); the artwork is not edited or recoloured. The scan page shows the full logo. | One asset, no generated variants. |

## Gmail add-on (bonus)

Requested directly by the user on 2026-12-06, ahead of stage 5 (PLAN.md lists it as a stage 8 bonus).

| # | Decision | Why |
|---|---|---|
| G1 | The add-on reads the **original MIME** (`getRawContent()`) after the click and sends it as `message/rfc822`. The server runs the same `parse_email -> analyze -> assess_risk` pipeline as an upload. | The parser relies on all headers (including duplicates), body variants and attachment metadata. One pipeline, one score. |
| G2 | Google does not document whether `getRawContent()` works under `gmail.addons.current.message.action` (the reference lists only `mail.google.com`, the same as for `getSubject()`). If it throws, the add-on sends only the fields Google's examples read (From, Reply-To, Subject, plain/HTML body) as JSON. `gmail.parse_fields` marks headers, authentication and attachments **unavailable**, so their rules are UNDETERMINED, sufficiency is LIMITED and the card and report say "Limited coverage". | Honest reduced input without widening scopes. Reuses the existing `ParsedEmail.unavailable` mechanism (D3). Nothing is invented. Not yet verified in a live Test Deployment. |
| G3 | **Owner binding**: Deckard had no users. One owner id (`DECKARD_OWNER_ID`, default `owner`) with two separate secrets: `DECKARD_OWNER_KEY` (browser sign-in → HMAC-signed, HttpOnly, SameSite=Lax, Secure session cookie, 12 h) and `DECKARD_ADDON_KEY` (add-on bearer). Either secret missing or under 16 characters disables that path (fail closed). | The smallest explicit binding for a private demo. The owner comes from a credential, never from the email. Two keys, so a leaked add-on key cannot open the web UI. The session key is derived from the owner key, so rotating it ends all sessions. |
| G4 | Anonymous uploads keep working exactly as before (`owner` NULL, anonymous history). Scans by the signed-in owner (web or Gmail) go to the owner's history. Every history and sender-history query is filtered by owner. | Preserves existing behaviour. Gmail scans never appear in a shared history. |
| G5 | The full report JSON is stored (`reports` table) **only for owned scans**. `/report/<id>` requires the owner's session and returns 404 for unknown and foreign ids alike. An anonymous scan has no stored report, so its id opens nothing. | A scan id is a locator, not authorization. No public report route. The stored report contains rule results and short evidence strings, never the body. |
| G6 | Existing history files are migrated with `ALTER TABLE ADD COLUMN` (owner, source, input_mode). Old rows count as anonymous. | Keeps existing entries. |
| G7 | Findings order (card and web report): critical-override rule first, then weight (score contribution) descending, stable by ruleset order (`engine.matched_in_order`). The card shows the first three. | Same as the existing U7 order, with the override rule pinned first. With the current weights URL-001 (9) is already the largest, so the web report order does not change. |
| G8 | Limits and hygiene: 1 MiB for both modes (client check before sending, server `Content-Length` check, then a streaming byte count). `followRedirects: false`. The response is validated against fixed enums and a UUID scan id. The report URL is built from the validated id. All card text is escaped. Both sides log metadata only. All non-static responses are `Cache-Control: no-store`. | Hostile input. Credentials and email content must not leak via redirects, caches or logs. |
| G9 | Icon: `static/deckard_icon.png`, a 128 px crop of the existing sheep from `deckard_logo.webp` (cropped and scaled only, not redrawn). Card colours: brand `#EF2028`, risk tones and verdict labels from `style.css`/`result.html`. | Gmail needs a hosted PNG/JPG. Same visual identity as the web UI. |
| G10 | Add-on tests use Node's built-in `node:test` + `node:vm` with stub Apps Script services. No npm dependency. The end-to-end test starts the real server and maps `https://deckard.test` to local http. | No new dependency. Only TLS and Gmail itself are not exercised. |
