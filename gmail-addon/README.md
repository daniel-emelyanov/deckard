# Deckard Gmail add-on

A Google Workspace add-on for Gmail (Apps Script + CardService). The user opens a message, clicks
**Scan with Deckard**, and sees Deckard's verdict, risk score and up to three findings. **See Full
Analysis** opens that exact scan in the Deckard web UI. The add-on is a thin client: the Deckard
server runs the same parser, rules and scoring as a web upload.

```
Gmail (message open) -> card with "Scan with Deckard" + disclosure        (no message read, no request)
click -> GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken)
      -> GmailApp.getMessageById(e.gmail.messageId).getRawContent()    (exactly this one message)
      -> POST https://<deckard>/api/gmail/scan  (message/rfc822, Authorization: Bearer <add-on key>)
      -> Deckard: parse -> 48 rules -> score -> save to the owner's history -> summary JSON
      -> card: verdict, score, top 3 findings, "See Full Analysis" -> https://<deckard>/report/<scan_id>
browser -> /report/<scan_id> -> sign in if needed -> the stored report (owner only)
```

## Files

| File | Role |
|---|---|
| `appsscript.json` | manifest: scopes, URL allowlists, contextual trigger |
| `Code.js` | entry points `onGmailMessageOpen` (trigger) and `onScanClick` (button) |
| `Gmail.js` | reads the one selected message after the click |
| `Client.js` | the one HTTPS request to Deckard and validation of its answer |
| `Cards.js` | cards (start, result, problem states); all dynamic text escaped |
| `Config.js` | Script properties: origin, add-on key, icon URL |
| `tests/` | Node tests with stubbed Apps Script services (`node --test "gmail-addon/tests/*.test.mjs"`) |

Server side: `deckard/gmail.py` (input modes, card summary), `deckard/auth.py` (owner binding),
`deckard/web.py` (`/api/gmail/scan`, `/login`, `/logout`, `/report/<id>`), `deckard/history.py`.

## OAuth scopes (exact list)

| Scope | Why |
|---|---|
| `https://www.googleapis.com/auth/gmail.addons.execute` | lets the add-on run inside Gmail (in Google's current Gmail add-on quickstart manifest) |
| `https://www.googleapis.com/auth/gmail.addons.current.message.action` | read the **open** message, only after a user action, with the temporary token from the click event |
| `https://www.googleapis.com/auth/script.external_request` | `UrlFetchApp`: the one POST to Deckard |

Not requested: `mail.google.com`, `gmail.readonly`, `gmail.modify`, any send/compose scope,
`gmail.addons.current.message.readonly` (it would also grant the other messages in the thread).

### Original MIME under the action scope: what is verified and what is not

Deckard's parser needs the original message (all headers including duplicates, body variants,
attachment metadata), so the add-on asks for `getRawContent()` ("Show original").
Google's reference page lists only `https://mail.google.com/` for `getRawContent()`. It also lists
only that scope for `getSubject()` and `getPlainBody()`, which Google's own add-on examples call
with the add-on token. So the docs **do not settle** whether `getRawContent()` works under
`gmail.addons.current.message.action`. **This has not been checked in a live Test Deployment yet.**

If it throws, the add-on does **not** widen permissions. It falls back to the fields Google's
examples read (From, Reply-To, Subject, plain body, HTML body) and sends them as JSON. The server
marks headers, authentication results and attachments as *unavailable*, so those rules are
UNDETERMINED, data sufficiency is LIMITED, and both the card and the web report say
"Limited coverage". No header is invented. Which mode ran is shown in the card, the report
(`Source: Gmail add-on (original message | reduced input)`) and the history row.

## Security

- **No reads before the click.** The contextual trigger only builds the card. Switching messages
  does the same.
- **One message.** Only `getMessageById(e.gmail.messageId)`: no thread, no search, no changes. The
  button carries the message id it was built for. If the click event names another message,
  the add-on refuses to scan.
- **The Gmail token stays in Apps Script.** Deckard gets only the message and its own add-on key.
- **Destinations.** `DECKARD_ORIGIN` must be `https://host[:port]` (no path, no user info).
  The manifest allows fetch only to `<origin>/api/gmail/scan` and links only to `<origin>/report/`.
  `followRedirects: false`, so a redirect cannot re-send the message or key elsewhere.
- **Server auth.** Bearer add-on key, compared in constant time. If the key is missing or shorter
  than 16 characters, the endpoint returns 503 (fail closed). A wrong key gets 401, before the body is read.
- **Size.** 1 MiB (`max_upload_bytes`). The add-on checks before sending. The server checks
  `Content-Length` and then counts bytes while reading, so a chunked body is also cut off. Oversized →
  explicit "Message too large" card.
- **Attachments.** In raw MIME they travel inside the message, base64-encoded, as opaque bytes. Deckard reads
  only their metadata (name, type), never decodes, opens or keeps them. Links are never followed.
- **Nothing raw is stored.** The message is parsed in memory. For an owned scan Deckard stores the
  summary row and the report (rule results and short evidence strings), never the body or attachments.
- **Logs.** Apps Script: `{event, outcome, scanId, ms}` only. Server: scan id, mode, size, verdict, score, duration.
- **Untrusted text.** Card text is HTML-escaped. The response is validated (scan id must be a UUID,
  verdict, level and severity from fixed lists). The report link is built from the validated id. The web UI keeps
  Jinja autoescaping and the strict CSP.
- **Report access.** `/report/<id>` needs the owner's session. Without one it redirects to `/login?next=...`
  and, after sign-in, back to the same report. Unknown and foreign ids both get 404.
  History is filtered by owner, so Gmail scans never appear in the anonymous history.

## Setup

### A. Can be done now (no HTTPS endpoint needed)

1. Run the tests:
   ```bash
   .venv/Scripts/python -m pytest -q                 # server, including tests/test_gmail.py
   node --test "gmail-addon/tests/*.test.mjs"        # add-on (stubs) + local end-to-end
   ```
2. Choose two secrets (16+ characters each, different from each other). Keep them out of Git:
   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(32))"   # run twice
   ```
3. Local rehearsal of the web side:
   ```powershell
   $env:DECKARD_OWNER_KEY = "<owner key>"; $env:DECKARD_ADDON_KEY = "<add-on key>"
   $env:DECKARD_COOKIE_SECURE = "0"          # only for plain http on localhost
   .venv\Scripts\python.exe -m uvicorn deckard.web:app --port 8000
   ```
   Open http://localhost:8000/login, sign in, and upload `tests/samples/phishing.eml`. The report shows
   "Saved to your history", and the row in History links to it.
4. Create the Apps Script project: https://script.google.com → **New project**, name it "Deckard".
   **Project Settings** → check **Show "appsscript.json" manifest file in editor**.
   Create the script files `Config`, `Gmail`, `Client`, `Cards`, `Code` and paste each `.js` file into
   the file with the same name. Paste `appsscript.json` over the manifest.
   (Or use `clasp push` from this folder. `tests/` is not part of the add-on.)

### B. Needs the Deckard HTTPS endpoint

1. Server environment: `DECKARD_OWNER_KEY`, `DECKARD_ADDON_KEY` (optional `DECKARD_OWNER_ID`, default
   `owner`). Leave `DECKARD_COOKIE_SECURE` unset (secure cookies) when serving over HTTPS.
2. Manifest: replace `https://deckard.example.com` in **three** places with the real origin:
   `urlFetchWhitelist`, `logoUrl`, `openLinkUrlPrefixes`.
3. Script properties (**Project Settings → Script properties**):
   - `DECKARD_ORIGIN` = `https://<host>` (no trailing slash)
   - `DECKARD_ADDON_KEY` = the server's add-on key
   - `DECKARD_ICON_URL` (optional) = defaults to `<origin>/static/deckard_icon.png`
4. **Deploy → Test deployments → Install → Done.** Per Google's docs, you need editor access to the script.
   Test users must be in the same domain as the script owner and have edit access.
5. Open Gmail (reload), open a message, open Deckard in the side panel, and authorize when asked. The
   consent screen should list only the three scopes above.

## Rehearsal (needs B)

Send yourself two synthetic messages from another account (no real threat data, reserved names only):

- **Benign**. Subject: `Lunch tomorrow?` Body: `Hi, are we still on for lunch at 12:30? Cheers.`
- **Suspicious**. Subject: `URGENT: verify your account now`. Body:
  `Your account will be suspended within 24 hours. Verify your password immediately at http://login-update.test/verify or http://192.0.2.10/login`
  (`login-update.test` is a synthetic entry in `deckard/data/malicious_urls.json`, so URL-001 forces
  CRITICAL / PHISHING through the critical override.)

For each message:
1. Open it: the Deckard card shows the button and the disclosure. Nothing has been sent yet.
2. Click **Scan with Deckard**: the card shows the verdict, `Risk … · score …/100` and up to three findings
   (an override rule first, then by score contribution). Check whether the Result section says
   "Limited coverage". That tells you whether `getRawContent()` worked under the action scope.
3. Click **See Full Analysis**: the browser opens `/report/<scan id>` (sign in if asked) and shows the same score.
4. Open **History** (signed in): the scan is at the top, File column "Gmail", time links to the report.
   Signed out, the History page does not show it.

Record the actual results. A live run is the only proof of the `getRawContent()` question above.

## Limitations

- One owner (single shared demo identity), not multi-user accounts. Its scope is the private interview demo.
- The sign-in form has no rate limiting or lockout. The key must be long and random.
- Script properties are shared by everyone who installs this test deployment. Fine for a test deployment
  by the owner, but not a design for a published add-on.
- Messages over 1 MiB (often because of attachments) are not scanned.
- The local end-to-end test maps `https://deckard.test` to plain http on 127.0.0.1. TLS, Gmail itself
  and the real `getRawContent()` behaviour are not exercised by any automated test.
