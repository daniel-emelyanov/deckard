"""Web UI and JSON API.

Run: uvicorn deckard.web:app --port 8000

Security: uploads are size-limited and only .txt/.eml are accepted; the file is parsed in memory
and never saved; all email text is rendered through Jinja autoescaping and no URL from an email
is ever made clickable; logs carry scan id, size and verdict only, never email content.
"""

import logging
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from deckard import history
from deckard.data_files import config
from deckard.engine import ENGINE_VERSION, RULESET_VERSION, report_to_dict, scan_bytes
from deckard.models import AnalysisStatus, AnalyzerResult, DataSufficiency, RuleStatus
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
    return response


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


def run_scan(data: bytes, filename: str | None):
    report = scan_bytes(data)
    previous = history.sender_history(report.email_summary.sender)
    history.save_scan(report, filename)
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
    report, previous = run_scan(data, file.filename)
    matched = [
        (r.analyzer_name.value, e, DEFAULT_POLICY.weights[e.rule_id])
        for r in report.analyzer_results for e in r.rule_evaluations if e.status == RuleStatus.MATCHED
    ]
    matched.sort(key=lambda m: -m[2])  # biggest score contribution first; stable within ties
    risk = report.risk_assessment
    return templates.TemplateResponse(request, "result.html", {
        "report": report,
        "risk": risk,
        "tone": risk_tone(risk.risk_level.value, risk.data_sufficiency.value),
        "analyzers": [analyzer_view(r) for r in report.analyzer_results],
        "matched": matched,
        "weights": DEFAULT_POLICY.weights,
        "previous": previous,
        "filename": file.filename,
    })


@app.get("/history", response_class=HTMLResponse)
def history_page(request: Request):
    return templates.TemplateResponse(request, "history.html", {"scans": history.list_scans(200)})


# ---------------------------------------------------------------- JSON


@app.post("/api/scan")
async def scan_api(file: UploadFile = File(...)):
    data = await read_upload(file)
    report, previous = run_scan(data, file.filename)
    return {"report": report_to_dict(report), "sender_history": previous}


@app.get("/api/history")
def history_api(limit: int = 50):
    return {"scans": history.list_scans(max(1, min(limit, 500)))}


@app.get("/health")
def health():
    """Liveness for the load balancer. Deliberately does not check the database: a DB outage
    would otherwise mark every instance unhealthy at once and remove the whole service."""
    return {"status": "ok", "version": ENGINE_VERSION}
