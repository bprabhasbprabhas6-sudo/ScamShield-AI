"""Tests for the documented risk formula, bands and recommendations."""

from __future__ import annotations

from scamshield.detection import explain
from scamshield.detection.features import FEATURE_ORDER, extract_url_features
from scamshield.detection.models import registry
from scamshield.detection.risk import combine, explanation_sentences, label_for, recommendations, risk_level
from scamshield.detection.types import Indicator


def indicator(severity: str = "medium", category: str = "url_structure", weight: float | None = None) -> Indicator:
    return Indicator(
        code=f"test_{severity}",
        title="Test indicator",
        category=category,
        severity=severity,
        explanation="Test explanation",
        weight=weight,
    )


def test_clean_result_is_low() -> None:
    assessment = combine(0.0, [], 0)
    assert assessment.score == 0
    assert assessment.level == "low"
    assert assessment.label == "legitimate"
    assert assessment.breakdown["method"].startswith("ml_prob")


def test_probability_and_only_contribute_within_caps() -> None:
    assessment = combine(1.0, [indicator("low"), indicator("medium")], 0)
    assert assessment.breakdown["ml_component"] == 55.0
    assert assessment.breakdown["rule_component"] <= 30.0
    assert assessment.breakdown["intel_component"] == 0.0


def test_probability_is_clamped() -> None:
    assert combine(4.0, [], 0).ml_probability == 1.0
    assert combine(-4.0, [], 0).ml_probability == 0.0


def test_critical_indicator_has_a_floor() -> None:
    assessment = combine(0.0, [indicator("critical")], 0)
    assert assessment.score >= 60
    assert assessment.level in {"medium", "high", "critical"}
    assert assessment.label == "suspicious"


def test_known_threat_has_a_floor() -> None:
    assessment = combine(0.0, [], 1)
    assert assessment.score >= 70
    assert assessment.breakdown["intel_component"] == 15.0


def test_risk_bands() -> None:
    assert risk_level(0) == "low"
    assert risk_level(19) == "low"
    assert risk_level(20) == "low"
    assert risk_level(44) == "low"
    assert risk_level(45) == "medium"
    assert risk_level(69) == "medium"
    assert risk_level(70) == "high"
    assert risk_level(84) == "high"
    assert risk_level(85) == "critical"
    assert risk_level(100) == "critical"
    assert label_for(10) == "legitimate"
    assert label_for(45) == "suspicious"
    assert label_for(70) == "malicious"


def test_recommendations_are_specific_and_capped() -> None:
    items = [indicator("critical", "credential_theft"), indicator("high", "payment_fraud")]
    actions = recommendations(items, kind="url", score=88)
    assert len(actions) <= 8
    joined = " ".join(actions).lower()
    assert "password" in joined or "otp" in joined
    assert any("password" in action.lower() for action in actions)

    calm = recommendations([], kind="sms", score=0)
    assert calm[0].startswith("No strong fraud")


def test_explanations_say_warnings_not_proof() -> None:
    empty = explanation_sentences([], 5, "low")
    assert "does not guarantee safety" in empty
    with_items = explanation_sentences([indicator("high")], 62, "high")
    assert "not proof of fraud" in with_items


def test_feature_contributions_from_trained_url_model() -> None:
    registry.load()
    if registry.url is None:  # pragma: no cover - artefacts are committed
        raise AssertionError("URL model artefact missing; run the trainer")
    features = extract_url_features("http://paypal-secure-verify.top/login")
    contributions = explain.feature_contributions(
        registry.url.pipeline, features.values, registry.url.feature_names or FEATURE_ORDER
    )
    assert contributions
    assert {"feature", "label", "value", "contribution", "direction"} <= set(contributions[0])


def test_text_contributions_from_trained_text_model() -> None:
    registry.load()
    if registry.text is None:  # pragma: no cover - artefacts are committed
        raise AssertionError("Text model artefact missing; run the trainer")
    contributions = explain.text_contributions(
        registry.text.pipeline, "Urgent: verify your KYC now or your account will be suspended"
    )
    assert contributions
    assert {"token", "contribution", "direction"} <= set(contributions[0])
