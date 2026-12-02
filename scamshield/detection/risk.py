"""Risk scoring and safety recommendations.

Scoring method (documented, deterministic and auditable)
-------------------------------------------------------
``risk_score = ml_component + rule_component + intel_component`` capped to 0..100

* ``ml_component``    0-55 : model probability x 55
* ``rule_component``  0-30 : 30 x (1 - exp(-sum(indicator points) / 22))
* ``intel_component`` 0-15 : 15 when a known-threat record matches

Diminishing returns are used for rules so that adding a tenth low-severity
signal does not inflate the score linearly. A critical indicator guarantees a
minimum score of 60 (never "low"), and a known-threat match guarantees 70.

Risk levels: low < 20, medium < 45, high < 70, otherwise critical.
A high score is a warning, not proof of fraud.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from ..config import settings
from .types import SEVERITY_ORDER, Indicator

ML_MAX = 55.0
RULE_MAX = 30.0
INTEL_MAX = 15.0
RULE_SCALE = 22.0


@dataclass(slots=True)
class RiskAssessment:
    score: int
    level: str
    label: str
    ml_probability: float
    breakdown: dict
    recommendations: list[str] = field(default_factory=list)


def risk_level(score: int) -> str:
    if score >= settings.risk_high:
        return "critical" if score >= 85 else "high"
    if score >= settings.risk_medium:
        return "medium"
    return "low"


def label_for(score: int) -> str:
    if score >= settings.risk_high:
        return "malicious"
    if score >= settings.risk_medium:
        return "suspicious"
    return "legitimate"


def combine(ml_probability: float, indicators: list[Indicator], intel_count: int) -> RiskAssessment:
    ml_probability = _clamp(ml_probability, 0.0, 1.0)
    ml_component = ml_probability * ML_MAX

    total_points = sum(ind.points for ind in indicators)
    rule_component = RULE_MAX * (1.0 - math.exp(-total_points / RULE_SCALE))
    intel_component = INTEL_MAX if intel_count else 0.0

    raw = ml_component + rule_component + intel_component

    max_severity = max(
        (ind.severity for ind in indicators),
        key=lambda s: SEVERITY_ORDER.get(s, 0),
        default="info",
    )
    if max_severity == "critical":
        raw = max(raw, 60.0)
    if intel_count:
        raw = max(raw, 70.0)

    score = int(round(_clamp(raw, 0.0, 100.0)))
    breakdown = {
        "ml_component": round(ml_component, 2),
        "rule_component": round(rule_component, 2),
        "intel_component": round(intel_component, 2),
        "rule_points_raw": round(total_points, 2),
        "indicator_count": len(indicators),
        "max_severity": max_severity,
        "method": "ml_prob*55 + 30*(1-exp(-points/22)) + 15*known_threat_match",
    }
    return RiskAssessment(
        score=score,
        level=risk_level(score),
        label=label_for(score),
        ml_probability=round(ml_probability, 4),
        breakdown=breakdown,
    )


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


_CATEGORY_ACTIONS: dict[str, list[str]] = {
    "credential_theft": [
        "Do not enter passwords, PINs, OTPs or card details on this page.",
        "Change any password you may have already shared and enable two-factor authentication.",
    ],
    "payment_fraud": [
        "Do not send money, gift cards, crypto or UPI payments to this recipient.",
        "Pay only through an official app or a verified, independently sourced phone number.",
    ],
    "reward_scam": [
        "Ignore the 'prize'. Legitimate lotteries never ask winners to pay a fee first.",
        "Do not share bank details or identity documents to 'release' a reward.",
    ],
    "job_scam": [
        "Never pay a registration, training or equipment fee to get a job.",
        "Verify the recruiter on the company's official careers page, not via the message.",
    ],
    "investment_scam": [
        "Guaranteed high returns are a red flag; check the regulator's register before investing.",
        "Do not transfer funds to a wallet or account promoted through an unsolicited message.",
    ],
    "impersonation": [
        "Contact the organisation using the number or app you already have, not the one in the message.",
        "Report the message to the impersonated organisation's abuse channel.",
    ],
    "social_engineering": [
        "Do not keep the conversation secret or stay on the line under pressure.",
        "Talk to someone you trust before acting on the request.",
    ],
    "url_structure": [
        "Type the official website address manually or use a saved bookmark.",
        "Check the full domain carefully — everything before the first '/' is what matters.",
    ],
    "url_reputation": [
        "Treat the domain as unverified until you confirm it from an independent source.",
    ],
    "obfuscation": [
        "Expand and preview shortened or redirected links before opening them.",
        "Copy the link into a text editor to see the real destination.",
    ],
    "transport": [
        "Never submit personal data on a page without a valid HTTPS certificate.",
    ],
    "malware": [
        "Do not download or open the linked file attachment.",
        "Scan any downloaded file with your operating system's security tool before opening.",
    ],
    "suspicious_link": [
        "Open the organisation's official app instead of tapping the link.",
        "If you already tapped it, close the page and do not log in.",
    ],
    "urgency": [
        "Slow down. Artificial deadlines exist to stop you from verifying the claim.",
    ],
    "threat": [
        "Threats of arrest, fines or account closure in a message are almost always bluff.",
        "Verify your account status by logging in through the official app or website.",
    ],
    "threat_intelligence": [
        "This indicator appears in a threat-intelligence record. Avoid all interaction with it.",
        "If you already interacted, contact your bank and report the incident immediately.",
    ],
    "infrastructure": [
        "Do not open the link; it points at a non-public or internal network address.",
    ],
    "refund_scam": [
        "Check refunds directly in your banking app. Never 'return' an overpayment on instruction.",
    ],
    "callback_fraud": [
        "Do not call back numbers supplied inside an unexpected message.",
    ],
}

_GENERAL_ACTIONS = [
    "Verify the request through a channel you initiate yourself (official app, saved number).",
    "Report the message to your bank, platform or national cybercrime portal.",
]


def recommendations(
    indicators: list[Indicator],
    *,
    kind: str = "url",
    intel_count: int = 0,
    score: int = 0,
) -> list[str]:
    actions: list[str] = []
    categories = {ind.category for ind in indicators}
    if intel_count:
        categories.add("threat_intelligence")
    for category in sorted(categories):
        for action in _CATEGORY_ACTIONS.get(category, [])[:2]:
            if action not in actions:
                actions.append(action)

    if score < settings.risk_medium:
        actions.insert(
            0,
            "No strong fraud indicators were found, but stay cautious: only trust information you can verify.",
        )
    else:
        if kind == "url":
            actions.insert(0, "Do not enter passwords, payment information, or OTPs on this website.")
        elif kind == "email":
            actions.insert(0, "Do not reply, open attachments, or click links in this email.")
        else:
            actions.insert(0, "Do not reply to this message or tap any links it contains.")

    for general in _GENERAL_ACTIONS:
        if general not in actions:
            actions.append(general)
    return actions[:8]


def explanation_sentences(indicators: list[Indicator], score: int, level: str) -> str:
    if not indicators:
        return (
            f"No suspicious indicators were detected, which produces a {level} risk score of {score}/100. "
            "This does not guarantee safety: always verify payment and login requests independently."
        )
    parts = [
        f"Analysis produced a {level} risk score of {score}/100 based on {len(indicators)} indicator(s).",
        "Key findings: " + "; ".join(ind.title for ind in indicators[:4]) + ".",
        "Risk scores are evidence-weighted warnings, not proof of fraud. Verify anything that involves money, "
        "credentials or identity through an official channel you initiate yourself.",
    ]
    return " ".join(parts)
