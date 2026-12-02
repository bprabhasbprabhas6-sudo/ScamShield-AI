"""PDF report rendering tests."""

from __future__ import annotations

from scamshield.reports.pdf import build_scan_report_pdf


def _sample_scan() -> dict:
    return {
        "id": "abc123def456",
        "kind": "url",
        "created_at": "2026-01-02T03:04:05Z",
        "content": "http://paypal-secure-verify.top/login",
        "result": {
            "label": "malicious",
            "risk_score": 88,
            "risk_level": "critical",
            "ml_probability": 0.91,
            "model_version": "url-test",
            "explanation": "Analysis produced a critical risk score.",
            "recommendations": ["Do not enter passwords.", "Report the message."],
            "breakdown": {
                "ml_component": 50.0,
                "rule_component": 28.0,
                "intel_component": 10.0,
                "indicator_count": 5,
                "method": "ml_prob*55 + 30*(1-exp(-points/22)) + 15*known_threat_match",
            },
        },
        "indicators": [
            {
                "title": "Brand impersonation",
                "severity": "critical",
                "evidence": "paypal-secure-verify.top",
            },
            {"title": "No TLS", "severity": "medium", "evidence": "HTTP"},
        ],
    }


def test_pdf_report_is_valid_document() -> None:
    pdf = build_scan_report_pdf(_sample_scan())
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 1000


def test_pdf_report_handles_missing_result() -> None:
    pdf = build_scan_report_pdf({"id": "x", "kind": "sms", "created_at": "not-a-date"})
    assert pdf.startswith(b"%PDF")
