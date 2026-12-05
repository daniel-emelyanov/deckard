"""Web UI and JSON API.

Run: uvicorn deckard.web:app --port 8000

Security: uploads are size-limited and only .txt/.eml are accepted; the file is parsed in memory
and never saved; all email text is rendered through Jinja autoescaping and no URL from an email
is ever made clickable; logs carry scan id, size and verdict only, never email content.
"""

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from deckard import history
from deckard.data_files import config
from deckard.engine import ENGINE_VERSION, report_to_dict, scan_bytes
from deckard.models import RuleStatus
from deckard.scoring import DEFAULT_POLICY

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


@app.middleware("http")
async def limits_and_headers(request: Request, call_next):
    # Reject oversized uploads before the body is read, when the client declares its size.
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > config()["max_upload_bytes"] + MULTIPART_OVERHEAD:
        return JSONResponse({"detail": "file too large"}, status_code=413)
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    )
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


# ---------------------------------------------------------------- HTML


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(request, "index.html", {
        "scans": history.list_scans(10),
        "max_kb": config()["max_upload_bytes"] // 1024,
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
    return templates.TemplateResponse(request, "result.html", {
        "report": report,
        "risk": report.risk_assessment,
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
