"""PDF security report generation (reportlab, pure Python)."""

from __future__ import annotations

import io
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from ..config import settings

LEVEL_COLORS = {
    "low": colors.HexColor("#1f9d55"),
    "medium": colors.HexColor("#b7791f"),
    "high": colors.HexColor("#c05621"),
    "critical": colors.HexColor("#c53030"),
}

SEVERITY_COLORS = {
    "info": colors.HexColor("#718096"),
    "low": colors.HexColor("#1f9d55"),
    "medium": colors.HexColor("#b7791f"),
    "high": colors.HexColor("#c05621"),
    "critical": colors.HexColor("#c53030"),
}


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "TitleX", parent=base["Title"], fontSize=20, leading=24, spaceAfter=2, alignment=TA_LEFT
        ),
        "subtitle": ParagraphStyle("SubX", parent=base["Normal"], fontSize=9, textColor=colors.HexColor("#4a5568")),
        "h2": ParagraphStyle(
            "H2X",
            parent=base["Heading2"],
            fontSize=12.5,
            spaceBefore=14,
            spaceAfter=6,
            textColor=colors.HexColor("#1a202c"),
        ),
        "body": ParagraphStyle("BodyX", parent=base["Normal"], fontSize=9.5, leading=14),
        "small": ParagraphStyle(
            "SmallX", parent=base["Normal"], fontSize=8, leading=11, textColor=colors.HexColor("#4a5568")
        ),
        "cell": ParagraphStyle("CellX", parent=base["Normal"], fontSize=8.5, leading=11.5),
        "cell_bold": ParagraphStyle(
            "CellBX", parent=base["Normal"], fontSize=8.5, leading=11.5, fontName="Helvetica-Bold"
        ),
        "score": ParagraphStyle("ScoreX", parent=base["Normal"], fontSize=34, leading=38, fontName="Helvetica-Bold"),
    }


def build_scan_report_pdf(scan: dict) -> bytes:
    """Render a scan dict (from ``scan_to_dict``) as a PDF byte string."""
    styles = _styles()
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"ScamShield AI report {scan.get('id', '')[:8]}",
        author="ScamShield AI",
    )
    result = scan.get("result") or {}
    level = (result.get("risk_level") or "unknown").lower()
    accent = LEVEL_COLORS.get(level, colors.HexColor("#4a5568"))
    story: list = []

    story.append(Paragraph("ScamShield AI", styles["title"]))
    story.append(Paragraph("Digital fraud detection &amp; cybersecurity awareness", styles["subtitle"]))
    story.append(Spacer(1, 4))
    story.append(HRFlowable(width="100%", thickness=1.2, color=accent, spaceBefore=2, spaceAfter=10))

    created = scan.get("created_at", "")
    try:
        created_display = datetime.fromisoformat(created.replace("Z", "+00:00")).strftime("%d %b %Y, %H:%M UTC")
    except ValueError:
        created_display = created
    meta_rows = [
        [Paragraph("Scan ID", styles["cell_bold"]), Paragraph(escape(str(scan.get("id", ""))), styles["cell"])],
        [
            Paragraph("Content type", styles["cell_bold"]),
            Paragraph(escape(str(scan.get("kind", "")).upper()), styles["cell"]),
        ],
        [Paragraph("Created", styles["cell_bold"]), Paragraph(escape(created_display), styles["cell"])],
        [
            Paragraph("Model", styles["cell_bold"]),
            Paragraph(escape(str(result.get("model_version") or "heuristic")), styles["cell"]),
        ],
    ]
    story.append(Table(meta_rows, colWidths=[30 * mm, 140 * mm]))
    story.append(Spacer(1, 12))

    score = result.get("risk_score", 0)
    score_table = Table(
        [
            [
                Paragraph(f"{score}", ParagraphStyle("S", parent=styles["score"], textColor=accent)),
                Paragraph(
                    f"<b>{escape(str(result.get('risk_level', 'unknown')).upper())} RISK</b><br/>"
                    f"Classification: {escape(str(result.get('label', 'unknown')))}<br/>"
                    f"Model probability: {float(result.get('ml_probability') or 0):.0%}",
                    styles["body"],
                ),
            ]
        ],
        colWidths=[36 * mm, 134 * mm],
    )
    score_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("BOX", (0, 0), (-1, -1), 1.0, accent),
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f7fafc")),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(score_table)

    story.append(Paragraph("What we found", styles["h2"]))
    story.append(Paragraph(escape(result.get("explanation") or "No explanation available."), styles["body"]))

    indicators = scan.get("indicators") or []
    if indicators:
        story.append(Paragraph("Detected indicators", styles["h2"]))
        rows = [
            [
                Paragraph("<b>Indicator</b>", styles["cell"]),
                Paragraph("<b>Severity</b>", styles["cell"]),
                Paragraph("<b>Evidence</b>", styles["cell"]),
            ]
        ]
        for ind in indicators[:14]:
            severity = str(ind.get("severity", "")).lower()
            rows.append(
                [
                    Paragraph(escape(str(ind.get("title", ""))), styles["cell"]),
                    Paragraph(
                        f"<font color='#{SEVERITY_COLORS.get(severity, colors.gray).hexval()[2:]}'>"
                        f"{escape(severity.upper())}</font>",
                        styles["cell"],
                    ),
                    Paragraph(escape(str(ind.get("evidence", ""))[:220]), styles["cell"]),
                ]
            )
        table = Table(rows, colWidths=[72 * mm, 22 * mm, 76 * mm], repeatRows=1)
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#edf2f7")),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e0")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(table)

    story.append(Paragraph("Recommended actions", styles["h2"]))
    for action in result.get("recommendations") or []:
        story.append(Paragraph(f"• {escape(str(action))}", styles["body"]))

    breakdown = result.get("breakdown") or {}
    if breakdown:
        story.append(Paragraph("Scoring breakdown", styles["h2"]))
        breakdown_rows = [
            ["Model component", f"{breakdown.get('ml_component', 0)} / 55"],
            ["Rule component", f"{breakdown.get('rule_component', 0)} / 30"],
            ["Threat-intelligence component", f"{breakdown.get('intel_component', 0)} / 15"],
            ["Indicator count", str(breakdown.get("indicator_count", 0))],
        ]
        table = Table(breakdown_rows, colWidths=[80 * mm, 40 * mm])
        table.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e0")),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(table)
        story.append(Spacer(1, 4))
        story.append(Paragraph(escape(str(breakdown.get("method", ""))), styles["small"]))

    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=0.6, color=colors.HexColor("#cbd5e0"), spaceBefore=4, spaceAfter=6))
    story.append(
        Paragraph(
            "A high score is a warning, not proof of fraud. ScamShield AI combines a machine-learning model, "
            "explicit detection rules and optional threat-intelligence records. Always verify requests for money, "
            "credentials or identity through an official channel you initiate yourself. "
            f"Generated by {escape(settings.app_name)} v{escape(settings.version)}.",
            styles["small"],
        )
    )

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()


def _footer(canvas, doc) -> None:  # noqa: ANN001
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.HexColor("#718096"))
    canvas.drawString(18 * mm, 10 * mm, "ScamShield AI · Educational fraud-awareness report")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()
