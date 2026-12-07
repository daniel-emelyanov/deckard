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
| Brand detection | Keyword as a whole token, or as a substring only for keywords of 6+ chars ("chase" must not match "purchase"). Tokens are Latin letters, digits and Hebrew letters. 40 brands in `brands.json` (see S5). |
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
| HIGH | SND-001, SND-003, SND-004, SND-007, SND-008, SND-009, URL-002, URL-003, URL-008, AUTH-003, ATT-001, ATT-006, CNT-003, CNT-011 |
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
| E9 | History is SQLite locally and PostgreSQL on AWS (superseded by C1, 2026-12-07). | |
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

## Detection update (2026-12-07)

Real phishing samples (forwarded through Gmail) scored 0-2 / LOW. Causes and changes:

| # | Decision | Why |
|---|---|---|
| S1 | **Forwards.** `ParsedEmail.forwarded` holds the original's sender and subject: from a `message/rfc822` part ("forward as attachment"), else from the header block after the last forward marker in the body (Gmail, Outlook, Apple Mail; English and Hebrew Gmail). Every sender rule checks the From sender and the original sender and matches if either does; evidence fields of the original start with `forwarded.`. The explanation says that authentication and header results describe the forward. | A forward is scanned as the forwarder's message: a real Gmail account that passes SPF/DKIM/DMARC. The quoted block is text anyone can type, so it may only add findings, never clear them; authentication stays as it is. |
| S2 | **Thresholds 8 / 12 / 30** (were 10 / 25 / 45). Weights and group budgets are unchanged except S3. | With static rules, phishing sent from a domain the attacker owns passes authentication, so its score comes from sender, URL and content rules only: about 8-15 on the samples. Brand impersonation alone (SND-001 + SND-002 = 6) stays LOW; with one more concrete sign it is SUSPICIOUS; 12+ is PHISHING. Benign samples and checked legitimate cases (forwarded real alerts, real brand mail, Hebrew bank names) stay at 0-3. Trade-off: the bundled `suspicious.eml` (Microsoft impersonation + Reply-To + credential request + zip, score 13) is now PHISHING / HIGH. |
| S3 | **URL-008 Webmail Contact Link (3)**: a sender display name or subject (the original's too) names a brand, and a mailto: link goes to a free webmail domain (`webmail.json`) that is not approved for that brand. Addresses of the message's own parties (From, To, Cc, Delivered-To, and every forward header block) are excluded. The 3 points come from URL-001 (9 -> 6), whose weight is for reference only because it forces CRITICAL by override. | "Reply to report the user" scams carry no web link at all. A brand never asks customers to write to a personal mailbox. Mail clients turn header addresses into mailto: links, which are not contacts. |
| S4 | **Redirect wrappers** (Gmail `google.*/url?q=`, Outlook Safe Links `?url=`, Proofpoint v2/v3): the parser lists the wrapper and its destination (up to 3 levels). The display text goes with the destination; a display text that is itself a wrapper is unwrapped too. | Gmail rewrites every link of a forwarded message, so all URL rules saw only google.com. Read from the URL text; nothing is followed. |
| S5 | **Brands** 12 -> 40: security vendors, payments and crypto, delivery, common services, Israeli post, banks and card issuers (Latin and Hebrew names). Common words are left out or only used joined with another word (`upsdelivery`, `bookingcom`, `bankleumi`, so "Bituach Leumi" is not Bank Leumi); Max and gov.il are not listed (common word; gov.il is a public suffix). The first matching brand wins, so `cal` (Visa Cal) comes before `visa`. | Norton, McAfee and similar brands were not known, so their impersonation scored nothing. |
| S6 | **Smaller fixes.** URL-005 reads every IPv4 form browsers accept (octal `010036057340`, shortened `0x7f.1`). An unquoted comma in a display name (`"Microsoft account team", _ <a@b>`) no longer cuts off the brand. A brand name with no address (`Facebook <>`) matches SND-001/002. CNT-010 also finds capital-I / small-l swaps that reveal a keyword (`Iog`, `lD`), only in words with a capital letter. New phrases for unusual sign-in, expired subscriptions, failed payments, "verify it's really you". | Each one hid a real sample. |
| S7 | Ruleset 2.0, scoring 2.0, engine 1.1.0. | Old cache entries (C6) do not match the new versions and are not served. |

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
| G7 | Findings order (card and web report): critical-override rule first, then weight (score contribution) descending, stable by ruleset order (`engine.matched_in_order`). The card shows the first three. | Same as the existing U7 order, with the override rule pinned first. URL-001 is pinned first by the override, whatever its weight (6 since S3). |
| G8 | Limits and hygiene: 1 MiB for both modes (client check before sending, server `Content-Length` check, then a streaming byte count). `followRedirects: false`. The response is validated against fixed enums and a UUID scan id. The report URL is built from the validated id. All card text is escaped. Both sides log metadata only. All non-static responses are `Cache-Control: no-store`. | Hostile input. Credentials and email content must not leak via redirects, caches or logs. |
| G9 | Icon: `static/deckard_icon.png`, a 128 px crop of the existing sheep from `deckard_logo.webp` (cropped and scaled only, not redrawn). Card colours: brand `#EF2028`, risk tones and verdict labels from `style.css`/`result.html`. | Gmail needs a hosted PNG/JPG. Same visual identity as the web UI. |
| G10 | Add-on tests use Node's built-in `node:test` + `node:vm` with stub Apps Script services. No npm dependency. The end-to-end test starts the real server and maps `https://deckard.test` to local http. | No new dependency. Only TLS and Gmail itself are not exercised. |

## Cloud (AWS deployment, 2026-12-07)

Source of truth: [CLOUD_ARCHITECTURE_SPECIFICATION_FIXED.md](CLOUD_ARCHITECTURE_SPECIFICATION_FIXED.md).
Only implementation details left open by the approved design are recorded here.

| # | Decision | Why |
|---|---|---|
| C1 | `history.py` picks PostgreSQL when `DECKARD_DB_HOST` is set, otherwise SQLite (unchanged default). SQL is written once with `?` placeholders and converted to `%s` for psycopg. No ORM. Timestamps stay ISO-8601 UTC text in both databases. | One file, one set of queries, local behaviour untouched. ISO UTC strings sort correctly, and the existing SQLite rows keep working. |
| C2 | psycopg 3 (binary wheel, bundles libpq) + psycopg-pool (max 4 per process) + redis-py. | psycopg is the standard PostgreSQL driver. The pool avoids a TLS handshake to RDS per query. Two instances x 4 connections stays far below db.t3.micro's limit. redis-py is the spec's client. All three were tested against real PostgreSQL 16 and Valkey 8 containers. |
| C3 | DB identities: RDS-managed admin secret (never in Terraform state, never readable by the EC2 role). App role `deckard_app` is created by `deploy/db_init.py` from the operator's machine through an SSM Session Manager port forward. It gets LOGIN, CONNECT, NOCREATEDB/NOCREATEROLE, a 20-connection limit, and `USAGE, CREATE` on schema `deckard` (owned by the admin), where the app creates and owns its tables at startup. The script then checks that the role has no superuser, createdb, createrole or bypassrls attribute. | RDS is private and there is no NAT/Lambda/bastion. The port forward needs no new resource and keeps admin credentials off the instances. The app role must be able to create its own tables (the spec requires automatic schema init by the app), so it may create in one schema and nowhere else (tested: CREATE in `public`, CREATE ROLE and CREATE DATABASE are denied). Two RDS differences found on the first real run (2026-12-07): the RDS admin is not a superuser, so it may not state `NOSUPERUSER` (new roles never are; verified afterwards instead), and PostgreSQL 16 does not let it `CREATE SCHEMA ... AUTHORIZATION <app role>`. The admin-owned schema with a grant is also slightly tighter: the app cannot drop or rename the schema. |
| C4 | Schema init: `CREATE ... IF NOT EXISTS` plus `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` inside one transaction that first takes `pg_advisory_xact_lock`. | Repeatable. The lock serializes the two servers, because concurrent `CREATE TABLE IF NOT EXISTS` can fail on the catalog. Tested with 4 parallel inits. |
| C5 | If the database is unreachable at startup, the app logs `database_connection_failure` and exits. Docker's `unless-stopped` policy restarts it with back-off. During requests, database errors give HTTP 503 (type-only log). `/health` stays DB-independent (E5). | An instance without its history store must not take traffic: health fails until it starts, so the ALB routes nothing to it. This also enforces "DB schema ready before serving" during the staged deployment. |
| C6 | Cache key = `deckard:scan:<fingerprint>:<input mode>:<sha256(input)>`. Fingerprint = SHA-256 of engine, ruleset and scoring versions **and the bytes of every `deckard/data/*.json`**. Input modes: `file` (upload), `raw_mime` (Gmail MIME), `gmail_fields` (Gmail reduced; hashed as canonical sorted JSON of the validated fields). | Any change to detection data or versions changes every key, and no manual bump is needed for data edits. Code-only rule changes must bump `RULESET_VERSION` (as before). Modes never share results, so a limited-coverage result is never served for full MIME. |
| C7 | Cached value = the report **without** `metadata` (scan id, timestamp, timing). Owner, file name and sender history are never cached. A hit gets a new UUID4 and UTC timestamp and is saved as a new history row, with the caller's own sender history. | The cached part is a pure function of the input bytes. Anyone who gets a hit already holds the identical email, so nothing leaks across users. It does contain evidence excerpts (sender, URLs, subject), the same as the stored report. Residual risk: hit latency can reveal that someone scanned the same email within the hour. |
| C8 | Not cached: results with any rule ERROR, and time-dependent results (Date header present, no Received header: HDR-006 compares with the scan time). | A transient failure or a clock-dependent verdict must not be replayed for an hour. |
| C9 | Cache failure handling: 0.3 s connect/command timeout (`DECKARD_CACHE_TIMEOUT`), redis-py retries **off**, any error logs `cache_error` (type only), and the cache is skipped for 30 s. | Found in testing: redis-py 8 retries 3x by default, so a dead cache added 3.6 s to a scan. With retries off it costs one timeout, then nothing for 30 s. The scan and persistence always continue. |
| C10 | Valkey user `deckard_app`, access string `on ~deckard:* -@all +get +set +ping`, in a Valkey user group (no default user). | Least privilege. Tested with redis-py against Valkey 8: works, other key prefixes and admin commands (FLUSHALL) are denied. |
| C11 | JSON logs (`deckard/logs.py`): message = event name. Only an allowlist of fields is written, and exceptions are logged by **type** only. The uvicorn access log is off. `instance_id` comes from `DECKARD_INSTANCE_ID` (the host reads it from IMDSv2). | Secrets or email text can't reach logs by accident: unknown fields are dropped. The access log would record every path and client IP, and ALB metrics already count requests. |
| C12 | **Secrets**: one runtime secret `deckard/runtime` (DB app user/password, cache user/password, owner key, add-on key) plus the RDS-managed admin secret. Values come from Terraform `ephemeral random_password` and are written with write-only arguments (`secret_string_wo`, `passwords_wo`). Only the CloudFront origin header is a normal value (it is in state). | Two secrets keep cost and IAM minimal while still separating admin from app. Ephemeral + write-only keeps the passwords and keys **out of Terraform state and plans**. The origin header has to be a plain argument of CloudFront and the ALB rule. |
| C13 | Secrets reach the container through a root-only env file on tmpfs (`/run/deckard`), deleted right after `docker run`. Container: `--read-only`, `--cap-drop ALL`, `no-new-privileges`, non-root, `--restart unless-stopped`, awslogs `mode=non-blocking`. IMDSv2 hop limit 1. | Nothing on persistent disk except Docker's own container config (root-only). Hop limit 1 means a bridged container cannot reach instance metadata. Non-blocking logging means a CloudWatch problem cannot stall the app. |
| C14 | Alarm missing-data: 5xx = `notBreaching` (no traffic is fine); target health = `breaching` (ALB always publishes it, so a gap is suspicious); status check, CPU, memory, RDS storage = `missing` (INSUFFICIENT_DATA). | The spec asks to tell missing traffic apart from missing telemetry. A deliberately stopped instance shows "unknown", not a fake failed status check. |
| C15 | **Unhealthy Target alarm = `max(UnHealthyHostCount, 2 - HealthyHostCount) >= 1`.** | AWS documents a stopped instance as target state `unused` (Target.InvalidState), not `unhealthy`. `UnHealthyHostCount` alone could therefore stay 0 in the failover demo. The expression covers both. Same intent as the spec, different metric formula: **approved by the user on 2026-12-07**. |
| C16 | CPU alarm: 2 x 5-minute periods (basic monitoring). Memory: 5 x 60 s. Status check: 2 x 60 s. 5xx: ELB + target via `FILL(..., 0)` sum. RDS: FreeStorageSpace min < 2 GiB over 5 min. OK actions are also sent, to show recovery. | Matches the approved durations with free metric resolutions. |
| C17 | CloudWatch agent: `mem_used_percent` and `disk_used_percent` (root `/` only), 60 s, `omit_hostname`, InstanceId dimension, `drop_device`. The disk metric keeps `path` and `fstype` dimensions (the dashboard assumes `xfs`). | Four custom series in total. To verify after deploy with `list-metrics`. |
| C18 | ECR: IMMUTABLE tags, scan on push, keep 5 images, `force_delete` so destroy removes images. Secrets: `recovery_window_in_days = 0`. RDS: no final snapshot, automated backups deleted. | Clean, verifiable teardown (spec 10). |
| C19 | AMI from the public SSM parameter, with `ignore_changes = [ami]`. `user_data_replace_on_change = true`: a new image tag replaces instances, done one at a time with `-target` (DEPLOYMENT.md step 8). | No surprise replacement when AWS publishes a newer AMI. Explicit, rolling image updates. |
| C20 | ALB: `drop_invalid_header_fields`, deregistration delay 30 s, listener default 403, forward only with header `X-Deckard-Origin-Verify`. CloudFront `PriceClass_100`. | Faster failover demo. Cheapest edge set. Origin protection as specified. |
