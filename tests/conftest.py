"""Shared helpers. All test data is synthetic (reserved domains: .example, .test, TEST-NET IPs)."""

from pathlib import Path

import pytest

from deckard.engine import scan_bytes
from deckard.parser import parse_email

SAMPLES = Path(__file__).parent / "samples"

TRUSTED_AUTH = "Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=a@shop.example; dkim=pass header.i=@shop.example; dmarc=pass header.from=shop.example"


def eml(headers: list[str] | None = None, body: str = "Hello.", extra: str = "") -> bytes:
    """Build a simple message. Defaults give a clean, well-formed email."""
    if headers is None:
        headers = []
    names = {h.split(":", 1)[0].lower() for h in headers}
    defaults = [
        "From: Shop <news@shop.example>",
        "To: user@example.org",
        "Subject: Weekly news",
        "Date: Tue, 01 Dec 2026 09:00:00 +0000",
        "Message-ID: <1@shop.example>",
    ]
    lines = [d for d in defaults if d.split(":", 1)[0].lower() not in names] + headers
    return ("\r\n".join(lines) + "\r\n\r\n" + body + extra).encode("utf-8")


def parse(data: bytes):
    return parse_email(data)


def rule(report, rule_id: str):
    for result in report.analyzer_results:
        for evaluation in result.rule_evaluations:
            if evaluation.rule_id == rule_id:
                return evaluation
    raise KeyError(rule_id)


def status(data: bytes, rule_id: str) -> str:
    return rule(scan_bytes(data), rule_id).status.value


@pytest.fixture
def sample():
    def read(name: str) -> bytes:
        return (SAMPLES / name).read_bytes()
    return read
