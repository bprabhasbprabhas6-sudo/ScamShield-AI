"""Shared datatypes for the detection layer."""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_POINTS: dict[str, float] = {
    "info": 0.0,
    "low": 4.0,
    "medium": 8.0,
    "high": 13.0,
    "critical": 18.0,
}

SEVERITY_ORDER: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(slots=True)
class Indicator:
    """A single explainable piece of evidence attached to a scan."""

    code: str
    title: str
    category: str
    severity: str
    explanation: str
    evidence: str = ""
    source: str = "rule"
    weight: float | None = None

    @property
    def points(self) -> float:
        return self.weight if self.weight is not None else SEVERITY_POINTS.get(self.severity, 0.0)

    def as_dict(self) -> dict:
        return {
            "code": self.code,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "explanation": self.explanation,
            "evidence": self.evidence,
            "source": self.source,
            "weight": round(self.points, 2),
        }


@dataclass(slots=True)
class IntelHit:
    """Result of a threat-intelligence lookup."""

    indicator_type: str
    value: str
    source: str
    description: str
    severity: str = "high"
    reference: str = ""
    last_checked: str | None = None
    extra: dict = field(default_factory=dict)
