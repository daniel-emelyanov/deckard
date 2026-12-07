"""Scoring policy and risk assessment.

Score = sum of the weights of unique MATCHED rule IDs. No normalization, caps or bonuses.
Weights and thresholds are an initial heuristic calibration, not probabilities.
"""

from dataclasses import dataclass

from deckard.models import (
    DataSufficiency,
    DecisionMethod,
    RiskAssessment,
    RiskLevel,
    RuleEvaluation,
    RuleStatus,
    Verdict,
)

SCORING_VERSION = "2.0"

# Weights from docs/RULES.md. Each analyzer group must sum to its budget below.
WEIGHTS = {
    # Sender (25)
    "SND-001": 4, "SND-002": 2, "SND-003": 3, "SND-004": 3, "SND-005": 1,
    "SND-006": 1, "SND-007": 4, "SND-008": 3, "SND-009": 3, "SND-010": 1,
    # URL (23)
    # URL-001 forces CRITICAL by override, so its weight is for reference only; 3 of its former
    # 9 points went to URL-008 to keep the group budget at 23.
    "URL-001": 6, "URL-002": 4, "URL-003": 5, "URL-004": 1, "URL-005": 2, "URL-006": 1, "URL-007": 1,
    "URL-008": 3,
    # Authentication (20)
    "AUTH-001": 4, "AUTH-002": 4, "AUTH-003": 8, "AUTH-004": 1, "AUTH-005": 1, "AUTH-006": 2,
    # Attachment (17)
    "ATT-001": 4, "ATT-002": 5, "ATT-003": 2, "ATT-004": 1, "ATT-005": 2, "ATT-006": 3,
    # Header (9)
    "HDR-001": 1, "HDR-002": 2, "HDR-003": 1, "HDR-004": 0, "HDR-005": 1, "HDR-006": 1,
    "HDR-007": 1, "HDR-008": 2,
    # Content (6)
    "CNT-001": 0, "CNT-002": 1, "CNT-003": 2, "CNT-004": 1, "CNT-005": 0, "CNT-006": 0,
    "CNT-007": 0, "CNT-008": 0, "CNT-009": 0, "CNT-010": 1, "CNT-011": 1,
}

RULE_COUNT = 49

GROUP_BUDGETS = {"SND": 25, "URL": 23, "AUTH": 20, "ATT": 17, "HDR": 9, "CNT": 6}

# (lowest score of the band, level, verdict), ascending, first band starts at 0.
# Calibrated on real phishing (docs/DECISIONS.md S2): brand impersonation alone (SND-001 + SND-002
# = 6) stays LOW, plus one more concrete sign reaches SUSPICIOUS, and a phishing message from a
# domain the attacker owns (authentication passes) can still reach PHISHING.
THRESHOLDS = [
    (0, RiskLevel.LOW, Verdict.LIKELY_LEGITIMATE),
    (8, RiskLevel.MEDIUM, Verdict.SUSPICIOUS),
    (12, RiskLevel.HIGH, Verdict.PHISHING),
    (30, RiskLevel.CRITICAL, Verdict.PHISHING),
]

OVERRIDE_IDS = ["URL-001"]  # a match forces CRITICAL / PHISHING


@dataclass(frozen=True)
class ScoringPolicy:
    weights: dict[str, int]
    thresholds: list[tuple[int, RiskLevel, Verdict]]
    override_ids: list[str]
    version: str = SCORING_VERSION


DEFAULT_POLICY = ScoringPolicy(WEIGHTS, THRESHOLDS, OVERRIDE_IDS)


def validate_policy(policy: ScoringPolicy, rule_ids: list[str] | None = None) -> None:
    """Raise ValueError if the policy is inconsistent. Run once at startup."""
    errors = []
    if len(policy.weights) != RULE_COUNT:
        errors.append(f"expected {RULE_COUNT} rule ids, found {len(policy.weights)}")
    for rule_id, weight in policy.weights.items():
        if not isinstance(weight, int) or isinstance(weight, bool) or weight < 0:
            errors.append(f"{rule_id}: weight must be a non-negative integer")
    for prefix, budget in GROUP_BUDGETS.items():
        total = sum(w for r, w in policy.weights.items() if r.split("-")[0] == prefix)
        if total != budget:
            errors.append(f"{prefix} weights sum to {total}, expected {budget}")
    if sum(policy.weights.values()) != 100:
        errors.append("weights do not sum to 100")
    starts = [t[0] for t in policy.thresholds]
    if not starts or starts[0] != 0 or starts != sorted(set(starts)):
        errors.append("thresholds must start at 0 and be strictly ascending")
    for rule_id in policy.override_ids:
        if rule_id not in policy.weights:
            errors.append(f"override id {rule_id} is not a known rule")
    if rule_ids is not None:
        if len(rule_ids) != len(set(rule_ids)):
            errors.append("duplicate rule ids in the ruleset")
        if set(rule_ids) != set(policy.weights):
            errors.append("ruleset ids and policy ids differ")
    if errors:
        raise ValueError("invalid scoring policy: " + "; ".join(errors))


def data_sufficiency(evaluations: list[RuleEvaluation]) -> DataSufficiency:
    """Describes how much could be checked. It never changes the decision."""
    statuses = [e.status for e in evaluations]
    decided = sum(1 for s in statuses if s in (RuleStatus.MATCHED, RuleStatus.NOT_MATCHED))
    if decided == 0:
        return DataSufficiency.INSUFFICIENT
    if any(s in (RuleStatus.ERROR, RuleStatus.UNDETERMINED) for s in statuses):
        return DataSufficiency.LIMITED
    return DataSufficiency.SUFFICIENT


def assess_risk(evaluations: list[RuleEvaluation], policy: ScoringPolicy = DEFAULT_POLICY) -> RiskAssessment:
    matched_ids = sorted({e.rule_id for e in evaluations if e.status == RuleStatus.MATCHED})
    score = sum(policy.weights[r] for r in matched_ids)

    level, verdict = policy.thresholds[0][1], policy.thresholds[0][2]
    for start, band_level, band_verdict in policy.thresholds:
        if score >= start:
            level, verdict = band_level, band_verdict

    overrides = sorted(r for r in matched_ids if r in policy.override_ids)
    if overrides:
        level, verdict = RiskLevel.CRITICAL, Verdict.PHISHING
        method = DecisionMethod.CRITICAL_OVERRIDE
        triggering = overrides
        explanation = f"Critical override by {', '.join(overrides)} (score {score} kept for reference)."
    else:
        method = DecisionMethod.WEIGHTED_SCORING
        triggering = [r for r in matched_ids if policy.weights[r] > 0]
        explanation = f"Weighted score {score}/100 from {len(triggering)} weighted matched rule(s)."

    sufficiency = data_sufficiency(evaluations)
    if sufficiency != DataSufficiency.SUFFICIENT:
        explanation += f" Data sufficiency is {sufficiency.value}: some checks could not run."
    return RiskAssessment(score, level, verdict, method, triggering, sufficiency, explanation)
