"""Authentication rules: interpret SPF/DKIM/DMARC results already recorded by a trusted server.

Deckard does not verify anything itself (no DNS). The parser keeps only the topmost
Authentication-Results header and only if its authserv-id is in config "trusted_authserv_ids";
otherwise provenance is unknown and every rule here is UNDETERMINED.

Result handling (RFC 8601 values):
- pass, neutral, policy        -> not a failure
- fail, softfail, permerror    -> failure (permerror = broken published record)
- temperror                    -> UNDETERMINED (the server could not decide)
- none, or no result at all    -> missing
Several results for one method: any "pass" wins (one valid DKIM signature is enough),
otherwise any failure counts, otherwise temperror makes it undetermined.
"""

from deckard.analyzers import ev
from deckard.models import AnalyzerName, ParsedEmail, Rule, RuleResult, Severity, matched, not_matched, undetermined

ANALYZER = AnalyzerName.AUTHENTICATION

FAILURE = {"fail", "softfail", "permerror"}
NOT_FAILURE = {"pass", "neutral", "policy"}


def _results(email: ParsedEmail, method: str):
    """(results list, None) or (None, UNDETERMINED result)."""
    auth = email.authentication
    if auth is None:
        return None, undetermined(email.unavailable.get("authentication", "authentication results unavailable"))
    return getattr(auth, f"{method}_results") or [], None


def _outcome(results: list[str]) -> str:
    """Collapse several results into one of: pass, fail, temperror, missing, other."""
    real = [r for r in results if r != "none"]
    if not real:
        return "missing"
    if "pass" in real:
        return "pass"
    if any(r in FAILURE for r in real):
        return "fail"
    if "temperror" in real:
        return "temperror"
    return "other"


def _failure(email: ParsedEmail, method: str) -> RuleResult:
    results, early = _results(email, method)
    if early:
        return early
    outcome = _outcome(results)
    if outcome == "temperror":
        return undetermined(f"{method.upper()} temporary error at the receiving server")
    if outcome == "fail":
        return matched(ev(f"{method}_results", ", ".join(results), f"{method.upper()} did not pass"))
    return not_matched()


def _missing(email: ParsedEmail, method: str) -> RuleResult:
    results, early = _results(email, method)
    if early:
        return early
    if _outcome(results) == "missing":
        value = ", ".join(results) or "(no result)"
        return matched(ev(f"{method}_results", value, f"trusted server recorded no {method.upper()} result"))
    return not_matched()


def spf_failure(email): return _failure(email, "spf")
def dkim_failure(email): return _failure(email, "dkim")
def dmarc_failure(email): return _failure(email, "dmarc")
def spf_missing(email): return _missing(email, "spf")
def dkim_missing(email): return _missing(email, "dkim")
def dmarc_missing(email): return _missing(email, "dmarc")


RULES = [
    Rule("AUTH-001", "SPF Failure", Severity.MEDIUM, "SPF result is fail, softfail or permerror.", spf_failure),
    Rule("AUTH-002", "DKIM Failure", Severity.MEDIUM, "No DKIM signature passed and at least one failed.", dkim_failure),
    Rule("AUTH-003", "DMARC Failure", Severity.HIGH, "DMARC result is fail or permerror.", dmarc_failure),
    Rule("AUTH-004", "SPF Missing", Severity.LOW, "Trusted server recorded no SPF result or 'none'.", spf_missing),
    Rule("AUTH-005", "DKIM Missing", Severity.LOW, "Trusted server recorded no DKIM result or 'none'.", dkim_missing),
    Rule("AUTH-006", "DMARC Missing", Severity.LOW, "Trusted server recorded no DMARC result or 'none'.", dmarc_missing),
]
