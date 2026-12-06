# Deckard web UI + JSON API. The same image runs locally (SQLite, no cache) and on the two
# EC2 instances (RDS PostgreSQL + ElastiCache Valkey, selected by environment variables that the
# host passes in at `docker run`; nothing secret is baked into the image).
#
#   docker build -t deckard:local .
#   docker run --rm -p 127.0.0.1:8000:8000 -e DECKARD_COOKIE_SECURE=0 deckard:local
#
# Python 3.14 matches the version the project is developed and tested on (README).
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DECKARD_DB_PATH=/app/var/deckard_history.db     DECKARD_DB_CA_BUNDLE=/app/certs/rds-global-bundle.pem

WORKDIR /app

# Dependencies first, so code changes do not reinstall them. Runtime set only (no pytest/httpx).
COPY requirements.txt .
RUN pip install --root-user-action=ignore -r requirements.txt

# Unprivileged user. The code stays root-owned (read-only for the app); only the history
# directory is writable.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin deckard \
    && mkdir -p /app/var && chown deckard:deckard /app/var

# Public Amazon RDS CA bundle (vendored, see certs/README.md) for verify-full TLS to PostgreSQL.
COPY certs/rds-global-bundle.pem ./certs/

# Package code plus its runtime assets (data/*.json, templates/, static/).
COPY deckard/ ./deckard/

USER deckard
EXPOSE 8000

# Probes only the app's own /health endpoint on loopback; no email content or URL is fetched.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

# 0.0.0.0 inside the container so the published port is reachable from the host.
# No access log: it would record every path and client address; the app logs JSON events instead.
CMD ["uvicorn", "deckard.web:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
