"""Tests for the verdict logic."""

from phishing_detector.ai_analyzer import AIAnalysis
from phishing_detector.features import Indicator
from phishing_detector.verdict import compute_verdict


def _ind(severity: str) -> Indicator:
    return Indicator("test", severity, "d")


def test_no_indicators_is_legitimate():
    assert compute_verdict([]).label == "legitimate"


def test_many_high_indicators_is_phishing():
    verdict = compute_verdict([_ind("high")] * 3)
    assert verdict.label == "phishing"
    assert verdict.score == 90


def test_score_is_capped_at_100():
    assert compute_verdict([_ind("high")] * 10).score == 100


def test_ai_cannot_lower_the_verdict():
    # Simulates a successful prompt injection: the AI says "legitimate".
    liar = AIAnalysis(verdict="legitimate", confidence=100)
    verdict = compute_verdict([_ind("high")] * 3, liar)
    assert verdict.label == "phishing"


def test_ai_can_raise_the_verdict():
    indicators = [_ind("medium")]  # 15 points -> legitimate on rules alone
    assert compute_verdict(indicators).label == "legitimate"
    ai = AIAnalysis(verdict="phishing", confidence=100)  # +30 -> 45
    assert compute_verdict(indicators, ai).label == "suspicious"


def test_missing_ai_uses_rules_only():
    verdict = compute_verdict([_ind("high")], ai=None)
    assert verdict.ai is None
    assert verdict.label == "suspicious"  # 30 points