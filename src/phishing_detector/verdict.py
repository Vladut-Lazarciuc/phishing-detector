"""Verdict module.

Combines rule-based indicators with the (optional) AI analysis into a
single score and verdict.

DESIGN RULE: the AI may RAISE the risk, but it can never LOWER the verdict
below what the deterministic rules found. This limits the damage of a
successful prompt injection against the language model.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from phishing_detector.ai_analyzer import AIAnalysis
from phishing_detector.features import Indicator

# Points per indicator severity. These are heuristics, not probabilities.
SEVERITY_POINTS = {"low": 5, "medium": 15, "high": 30}

# Score thresholds (inclusive lower bounds).
SUSPICIOUS_THRESHOLD = 25
PHISHING_THRESHOLD = 60

# Extra points when the AI flags the email.
AI_POINTS = {"phishing": 30, "suspicious": 15, "legitimate": 0}

LEVELS = ("legitimate", "suspicious", "phishing")


@dataclass
class Verdict:
    """Final assessment of an email."""

    label: str                      # legitimate | suspicious | phishing
    score: int                      # 0..100
    rule_score: int                 # contribution of the rules alone
    indicators: list[Indicator] = field(default_factory=list)
    ai: AIAnalysis | None = None    # None if the AI step was skipped/failed
    notes: list[str] = field(default_factory=list)


def _label_for(score: int) -> str:
    if score >= PHISHING_THRESHOLD:
        return "phishing"
    if score >= SUSPICIOUS_THRESHOLD:
        return "suspicious"
    return "legitimate"


def compute_verdict(
    indicators: list[Indicator],
    ai: AIAnalysis | None = None,
    notes: list[str] | None = None,
) -> Verdict:
    """Combine rules and AI into the final verdict."""
    rule_score = min(100, sum(SEVERITY_POINTS[i.severity] for i in indicators))
    rule_label = _label_for(rule_score)

    score = rule_score
    if ai is not None:
        # Scale the AI bonus by its confidence (0..100).
        score += round(AI_POINTS[ai.verdict] * ai.confidence / 100)
    score = min(100, score)

    label = _label_for(score)

    # The AI can never lower the verdict below the rules' verdict.
    if LEVELS.index(label) < LEVELS.index(rule_label):
        label = rule_label
        score = max(score, rule_score)

    return Verdict(
        label=label,
        score=score,
        rule_score=rule_score,
        indicators=indicators,
        ai=ai,
        notes=notes or [],
    )