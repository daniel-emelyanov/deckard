"""Web UI and JSON API.

Run: uvicorn deckard.web:app --port 8000

Security: uploads are size-limited and only .txt/.eml are accepted; the file is parsed in memory
and never saved; all email text is rendered through Jinja autoescaping and no URL from an email
is ever made clickable; logs carry scan id, size and verdict only, never email content.

Ownership: anonymous uploads work as before and go to the anonymous history. A signed-in owner
(see auth.py) gets their own history and stored reports at /report/<scan_id>; the Gmail add-on
posts to /api/gmail/scan with its own key and its scans go to the same owner's history.
"""

import json
import logging
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from deckard import auth, gmail, history
from deckard.data_files import config
from deckard.engine import (ENGINE_VERSION, RULESET_VERSION, matched_in_order, report_from_dict, report_to_dict,
                            scan_bytes)
from deckard.models import AnalysisStatus, AnalyzerResult, DataSufficiency, DetectionReport, RuleStatus
from deckard.scoring import DEFAULT_POLICY, SCORING_VERSION

log = logging.getLogger("deckard")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

BASE = Path(__file__).parent
MULTIPART_OVERHEAD = 16 * 1024  # form boundaries and part headers around the file


@asynccontextmanager
async def lifespan(app: FastAPI):
    history.init_db()
    yield


app = FastAPI(title="Deckard", version=ENGINE_VERSION, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")  # autoescape is on for .html
templates.env.globals.update(engine_version=ENGINE_VERSION, ruleset_version=RULESET_VERSION,
                             scoring_version=SCORING_VERSION)

# Only our own files: the logo (img), static/app.js (script), static/style.css. No inline script
# or style is allowed, so nothing that ends up in the page from an email can run or restyle it.
CSP = ("default-src 'none'; style-src 'self'; img-src 'self'; script-src 'self'; "
       "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")


@app.middleware("http")
async def limits_and_headers(request: Request, call_next):
    # Reject oversized uploads before the body is read, when the client declares its size.
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > config()["max_upload_bytes"] + MULTIPART_OVERHEAD:
        return JSONResponse({"detail": "file too large"}, status_code=413)
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    if not request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store"  # reports and history are private
    return response


def session_owner(request: Request) -> str | None:
    return auth.read_session(request.cookies.get(auth.SESSION_COOKIE))


templates.env.globals["session_owner"] = session_owner


async def read_upload(file: UploadFile) -> bytes:
    """Validate name and size; returns the bytes. Raises HTTPException with a safe message."""
    name = (file.filename or "").lower()
    allowed = config()["allowed_extensions"]
    if not any(name.endswith(ext) for ext in allowed):
        raise HTTPException(400, f"only {', '.join(allowed)} files are accepted")
    limit = config()["max_upload_bytes"]
    data = await file.read(limit + 1)  # read at most one byte past the limit
    if len(data) > limit:
        raise HTTPException(413, f"file is larger than {limit} bytes")
    return data


def stored_record(report: DetectionReport, previous: dict, filename: str | None, source: str, input_mode: str) -> dict:
    return {"report": report_to_dict(report), "sender_history": previous, "filename": filename,
            "source": source, "input_mode": input_mode}


def run_scan(data: bytes, filename: str | None, owner: str | None = None):
    report = scan_bytes(data)
    previous = history.sender_history(report.email_summary.sender, owner)
    record = stored_record(report, previous, filename, "upload", "file") if owner else None
    history.save_scan(report, filename, owner=owner, stored_report=record)
    risk = report.risk_assessment
    log.info("scan id=%s bytes=%d verdict=%s score=%d sufficiency=%s",
             report.metadata.scan_id, len(data), risk.verdict.value, risk.score, risk.data_sufficiency.value)
    return report, previous


# ---------------------------------------------------------------- HTML presentation helpers


@dataclass
class AnalyzerView:
    """One analyzer card on the report page. `state` drives the colour and is always shown as text."""

    name: str
    state: str  # flagged | clear | nothing | partial | unavailable | error
    label: str
    matched: int
    decided: int  # rules that reached MATCHED or NOT_MATCHED
    total: int


def analyzer_view(result: AnalyzerResult) -> AnalyzerView:
    """Map an analyzer result to a display state. "Nothing to check" and "no data" are kept apart
    from "no indicators", so an analyzer that could not look is never shown as clean."""
    statuses = [e.status for e in result.rule_evaluations]
    matched = statuses.count(RuleStatus.MATCHED)
    decided = matched + statuses.count(RuleStatus.NOT_MATCHED)
    if result.error_message or RuleStatus.ERROR in statuses:
        state, label = "error", "Error"
    elif result.status == AnalysisStatus.FAILED:
        state, label = "unavailable", "No data"
    elif result.status == AnalysisStatus.PARTIAL:
        state, label = "partial", "Partial"
    elif decided == 0:
        state, label = "nothing", "Nothing to check"
    elif matched:
        state, label = "flagged", "Indicators found"
    else:
        state, label = "clear", "No indicators"
    return AnalyzerView(result.analyzer_name.value, state, label, matched, decided, len(statuses))


def risk_tone(risk_level: str, data_sufficiency: str) -> str:
    """CSS tone for a result: the risk level, or 'unknown' when there was no data to decide on."""
    return "unknown" if data_sufficiency == DataSufficiency.INSUFFICIENT.value else risk_level


templates.env.globals["risk_tone"] = risk_tone


# ---------------------------------------------------------------- HTML


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(request, "index.html", {
        "max_bytes": config()["max_upload_bytes"],
        "max_kb": config()["max_upload_bytes"] // 1024,
        "allowed": config()["allowed_extensions"],
    })


@app.post("/scan", response_class=HTMLResponse)
async def scan_page(request: Request, file: UploadFile = File(...)):
    try:
        data = await read_upload(file)
    except HTTPException as exc:
        return templates.TemplateResponse(request, "error.html", {"message": exc.detail}, status_code=exc.status_code)
    owner = session_owner(request)
    report, previous = run_scan(data, file.filename, owner)
    return render_report(request, report, previous, file.filename, saved=owner is not None)


def render_report(request: Request, report: DetectionReport, previous: dict, filename: str | None,
                  saved: bool = False, source: str = "upload", input_mode: str = "file"):
    risk = report.risk_assessment
    return templates.TemplateResponse(request, "result.html", {
        "report": report,
        "risk": risk,
        "tone": risk_tone(risk.risk_level.value, risk.data_sufficiency.value),
        "analyzers": [analyzer_view(r) for r in report.analyzer_results],
        "matched": matched_in_order(report),  # override rule first, then biggest contribution
        "weights": DEFAULT_POLICY.weights,
        "previous": previous,
        "filename": filename,
        "saved": saved,
        "source": source,
        "input_mode": input_mode,
    })


@app.get("/report/{scan_id}", response_class=HTMLResponse)
def report_page(request: Request, scan_id: str):
    """A stored report, only for its owner. The scan id is a locator, not a credential."""
    if not valid_scan_id(scan_id):
        return not_found(request)
    owner = session_owner(request)
    if owner is None:
        return RedirectResponse(f"/login?next=/report/{scan_id}", status_code=303)
    record = history.load_report(scan_id, owner)
    if record is None:  # unknown id and someone else's id get the same answer
        return not_found(request)
    return render_report(request, report_from_dict(record["report"]), record["sender_history"],
                         record["filename"], saved=True, source=record["source"], input_mode=record["input_mode"])


def valid_scan_id(value: str) -> bool:
    try:
        return str(uuid.UUID(value)) == value
    except ValueError:
        return False


def not_found(request: Request):
    return templates.TemplateResponse(request, "error.html", {
        "heading": "Report not found", "eyebrow": "Not found",
        "message": "No report with this id exists in your history.",
    }, status_code=404)


@app.get("/history", response_class=HTMLResponse)
def history_page(request: Request):
    owner = session_owner(request)
    return templates.TemplateResponse(request, "history.html", {"scans": history.list_scans(200, owner),
                                                                "owner": owner})


# ---------------------------------------------------------------- sign-in (owner binding)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next: str = "/"):
    return templates.TemplateResponse(request, "login.html", {
        "next": auth.safe_next(next), "configured": auth.sign_in_configured(), "error": None,
    }, status_code=200 if auth.sign_in_configured() else 503)


@app.post("/login", response_class=HTMLResponse)
def login(request: Request, key: str = Form(""), next: str = Form("/")):
    target = auth.safe_next(next)
    owner = auth.check_owner_key(key)
    if owner is None:
        log.info("login outcome=rejected")
        return templates.TemplateResponse(request, "login.html", {
            "next": target, "configured": auth.sign_in_configured(),
            "error": "That access key is not valid." if auth.sign_in_configured() else None,
        }, status_code=401 if auth.sign_in_configured() else 503)
    log.info("login outcome=ok")
    response = RedirectResponse(target, status_code=303)
    response.set_cookie(auth.SESSION_COOKIE, auth.make_session(owner), max_age=auth.SESSION_SECONDS,
                        httponly=True, secure=auth.cookie_secure(), samesite="lax", path="/")
    return response


@app.post("/logout")
def logout():
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(auth.SESSION_COOKIE, path="/")
    return response


# ---------------------------------------------------------------- JSON


@app.post("/api/scan")
async def scan_api(request: Request, file: UploadFile = File(...)):
    data = await read_upload(file)
    report, previous = run_scan(data, file.filename, session_owner(request))
    return {"report": report_to_dict(report), "sender_history": previous}


@app.get("/api/history")
def history_api(request: Request, limit: int = 50):
    return {"scans": history.list_scans(max(1, min(limit, 500)), session_owner(request))}


# ---------------------------------------------------------------- Gmail add-on


def gmail_error(status: int, code: str, detail: str, start: float) -> JSONResponse:
    log.info("gmail_scan outcome=%s status=%d ms=%d", code, status, (time.perf_counter() - start) * 1000)
    return JSONResponse({"error": code, "detail": detail}, status_code=status)


async def read_body_limited(request: Request, limit: int) -> bytes | None:
    """The request body, or None as soon as it grows past the limit (nothing is parsed before)."""
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


@app.post("/api/gmail/scan")
async def gmail_scan(request: Request):
    """One message from the Gmail add-on: raw MIME (message/rfc822) or, if Gmail does not
    provide it, the reduced JSON fields. Auth is the add-on key, independent of Gmail's token.
    The message is parsed in memory and never stored; only the report summary and report are."""
    start = time.perf_counter()
    if not auth.addon_configured():
        return gmail_error(503, "not_configured", "the Gmail add-on is not enabled on this server", start)
    owner = auth.check_addon_header(request.headers.get("authorization"))
    if owner is None:
        return gmail_error(401, "unauthorized", "add-on key rejected", start)
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type not in (gmail.RAW_CONTENT_TYPE, "application/json"):
        return gmail_error(415, "unsupported_type", "send message/rfc822 or application/json", start)

    limit = config()["max_upload_bytes"]
    body = await read_body_limited(request, limit)
    if body is None:
        return gmail_error(413, "too_large", f"message is larger than {limit} bytes", start)
    if not body.strip():
        return gmail_error(400, "empty", "empty message", start)
    parsed_json = None
    if content_type == "application/json":
        try:
            parsed_json = gmail.validate_fields(json.loads(body.decode("utf-8")))
        except (ValueError, UnicodeDecodeError):
            return gmail_error(400, "bad_request", "invalid message fields", start)

    report, input_mode = gmail.scan(body, content_type, parsed_json)
    previous = history.sender_history(report.email_summary.sender, owner)
    history.save_scan(report, None, owner=owner, source="gmail", input_mode=input_mode,
                      stored_report=stored_record(report, previous, None, "gmail", input_mode))
    risk = report.risk_assessment
    log.info("gmail_scan outcome=ok id=%s mode=%s bytes=%d verdict=%s score=%d ms=%d",
             report.metadata.scan_id, input_mode, len(body), risk.verdict.value, risk.score,
             (time.perf_counter() - start) * 1000)
    return gmail.card_summary(report, input_mode)


@app.get("/health")
def health():
    """Liveness for the load balancer. Deliberately does not check the database: a DB outage
    would otherwise mark every instance unhealthy at once and remove the whole service."""
    return {"status": "ok", "version": ENGINE_VERSION}
