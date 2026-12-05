from dataclasses import replace

import pytest

from deckard.models import DataSufficiency, DecisionMethod, RiskLevel, RuleEvaluation, RuleStatus, Severity, Verdict
from deckard.scoring import DEFAULT_POLICY, WEIGHTS, assess_risk, validate_policy


def ev(rule_id: str, status: RuleStatus = RuleStatus.MATCHED) -> RuleEvaluation:
    return RuleEvaluation(rule_id, rule_id, status, Severity.LOW, "")


def evaluations_with_score(target: int) -> list[RuleEvaluation]:
    """Pick matched rules (never URL-001) whose weights add up exactly to target."""
    chosen, total = [], 0
    for rule_id, weight in sorted(WEIGHTS.items(), key=lambda kv: -kv[1]):
        if rule_id == "URL-001" or weight == 0:
            continue
        if total + weight <= target:
            chosen.append(ev(rule_id))
            total += weight
    assert total == target
    others = [ev(r, RuleStatus.NOT_MATCHED) for r in WEIGHTS if r not in {e.rule_id for e in chosen}]
    return chosen + others


@pytest.mark.parametrize("score,level,verdict", [
    (0, RiskLevel.LOW, Verdict.LIKELY_LEGITIMATE),
    (9, RiskLevel.LOW, Verdict.LIKELY_LEGITIMATE),
    (10, RiskLevel.MEDIUM, Verdict.SUSPICIOUS),
    (24, RiskLevel.MEDIUM, Verdict.SUSPICIOUS),
    (25, RiskLevel.HIGH, Verdict.PHISHING),
    (44, RiskLevel.HIGH, Verdict.PHISHING),
    (45, RiskLevel.CRITICAL, Verdict.PHISHING),
    (91, RiskLevel.CRITICAL, Verdict.PHISHING),
])
def test_threshold_boundaries(score, level, verdict):
    risk = assess_risk(evaluations_with_score(score))
    assert risk.score == score
    assert risk.risk_level == level
    assert risk.verdict == verdict
    assert risk.decision_method == DecisionMethod.WEIGHTED_SCORING


def test_duplicate_rule_ids_counted_once():
    risk = assess_risk([ev("SND-001"), ev("SND-001"), ev("ATT-002")])
    assert risk.score == 4 + 5


def test_url001_alone_is_critical_override_and_keeps_score():
    risk = assess_risk([ev("URL-001")])
    assert risk.score == 9
    assert risk.risk_level == RiskLevel.CRITICAL
    assert risk.verdict == Verdict.PHISHING
    assert risk.decision_method == DecisionMethod.CRITICAL_OVERRIDE
    assert risk.triggering_rule_ids == ["URL-001"]


def test_empty_input_is_low_and_insufficient():
    risk = assess_risk([])
    assert (risk.score, risk.risk_level, risk.data_sufficiency) == (0, RiskLevel.LOW, DataSufficiency.INSUFFICIENT)


def test_triggering_ids_sorted_and_skip_zero_weight():
    risk = assess_risk([ev("SND-007"), ev("CNT-001"), ev("ATT-001")])
    assert risk.triggering_rule_ids == ["ATT-001", "SND-007"]


def test_data_sufficiency_levels():
    assert assess_risk([ev("SND-001", RuleStatus.NOT_MATCHED)]).data_sufficiency == DataSufficiency.SUFFICIENT
    limited = [ev("SND-001", RuleStatus.NOT_MATCHED), ev("SND-002", RuleStatus.UNDETERMINED)]
    assert assess_risk(limited).data_sufficiency == DataSufficiency.LIMITED
    only_na = [ev("SND-001", RuleStatus.NOT_APPLICABLE), ev("SND-002", RuleStatus.ERROR)]
    assert assess_risk(only_na).data_sufficiency == DataSufficiency.INSUFFICIENT


def test_sufficiency_never_changes_the_decision():
    full = assess_risk([ev("AUTH-003"), ev("ATT-002"), ev("URL-003"), ev("SND-001"), ev("SND-007")])
    limited = assess_risk([ev("AUTH-003"), ev("ATT-002"), ev("URL-003"), ev("SND-001"), ev("SND-007"),
                           ev("HDR-001", RuleStatus.UNDETERMINED)])
    assert (full.score, full.verdict) == (limited.score, limited.verdict)
    assert limited.data_sufficiency == DataSufficiency.LIMITED


def test_default_policy_is_valid():
    validate_policy(DEFAULT_POLICY, list(WEIGHTS))


@pytest.mark.parametrize("change", [
    lambda p: replace(p, weights={**p.weights, "SND-001": 5}),            # group sum breaks
    lambda p: replace(p, weights={**p.weights, "SND-001": -1}),           # negative
    lambda p: replace(p, weights={**p.weights, "SND-001": 4.0}),          # not an int
    lambda p: replace(p, weights={k: v for k, v in p.weights.items() if k != "CNT-001"}),  # 47 ids
    lambda p: replace(p, thresholds=list(reversed(p.thresholds))),       # not ascending
    lambda p: replace(p, thresholds=p.thresholds[1:]),                   # does not start at 0
    lambda p: replace(p, override_ids=["URL-999"]),                      # unknown override
])
def test_invalid_policy_is_rejected(change):
    with pytest.raises(ValueError):
        validate_policy(change(DEFAULT_POLICY))


def test_ruleset_must_match_policy():
    with pytest.raises(ValueError):
        validate_policy(DEFAULT_POLICY, list(WEIGHTS)[:-1] + ["XYZ-001"])
