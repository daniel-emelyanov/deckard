"""Analyzer modules. Each exposes ANALYZER (an AnalyzerName) and RULES (a list of Rule)."""

from deckard.models import Evidence

MAX_EVIDENCE_LENGTH = 200


def ev(field: str, value, description: str) -> Evidence:
    """Evidence with the value cut to a safe length (input is hostile and may be huge)."""
    text = str(value)
    if len(text) > MAX_EVIDENCE_LENGTH:
        text = text[:MAX_EVIDENCE_LENGTH] + "..."
    return Evidence(field, text, description)
