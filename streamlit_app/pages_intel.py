"""Threat-intelligence browser and reporting form."""

from __future__ import annotations

from datetime import datetime

import streamlit as st

from .auth_ui import require_login
from .backend import ApiError
from .state import get_backend, is_admin
from .ui import empty_state, esc, page_header, section, stat_card

TYPE_LABELS = {
    "domain": "Domain",
    "url": "URL",
    "phone": "Phone",
    "keyword": "Keyword",
}
SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#d97706",
    "low": "#059669",
}


def _format_time(value: str | None) -> str:
    if not value:
        return "—"
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).strftime("%d %b %Y")
    except ValueError:
        return value


def render() -> None:
    require_login()
    backend = get_backend()
    page_header(
        "Threat intelligence",
        "Indicators curated by administrators and promoted from reviewed community reports. "
        "A match is strong evidence, but it is still one part of the overall assessment.",
        kicker="Intelligence",
    )

    try:
        all_items = backend.threats(limit=100, offset=0).get("items") or []
    except ApiError as exc:
        st.error(f"Could not load intelligence: {exc.detail}")
        return

    counts = {key: 0 for key in TYPE_LABELS}
    for item in all_items:
        counts[item.get("indicator_type", "")] = counts.get(item.get("indicator_type", ""), 0) + 1

    cols = st.columns(4, gap="medium")
    with cols[0]:
        stat_card("Active indicators", len(all_items), "Curated and community", "#1d4ed8")
    with cols[1]:
        stat_card("Domains", counts.get("domain", 0), "Phishing infrastructure", "#0d9488")
    with cols[2]:
        stat_card("URLs", counts.get("url", 0), "Exact malicious pages", "#dc2626")
    with cols[3]:
        stat_card(
            "Phones / keywords", counts.get("phone", 0) + counts.get("keyword", 0), "Callback and wording", "#d97706"
        )

    st.write("")
    left, right = st.columns([2, 1], gap="large")
    with left:
        section("Browse indicators", "Search by value or description")
        with st.container(border=True):
            filter_cols = st.columns([1, 2.2], gap="small")
            with filter_cols[0]:
                indicator_type = st.selectbox(
                    "Type",
                    ["all", "domain", "url", "phone", "keyword"],
                    key="intel_type",
                )
            with filter_cols[1]:
                query = st.text_input("Search", key="intel_query", placeholder="paypal, KYC, +91…")
        try:
            payload = backend.threats(
                indicator_type=None if indicator_type == "all" else indicator_type,
                q=query.strip() or None,
                limit=100,
            )
        except ApiError as exc:
            st.error(exc.detail)
            return
        items = payload.get("items") or []
        if not items:
            empty_state(
                "🛰️",
                "No indicators match",
                "Try a broader search. The local database contains demonstration records seeded for this environment.",
            )
        else:
            for item in items:
                severity = (item.get("severity") or "medium").lower()
                color = SEVERITY_COLORS.get(severity, "#64748b")
                st.html(
                    f"""
                    <div class="ss-ind" style="border-left-color:{color}">
                      <div style="display:flex;justify-content:space-between;gap:.6rem;flex-wrap:wrap">
                        <p class="ss-ind-title">{esc(item.get("value"))}</p>
                        <span class="ss-ind-meta" style="color:{color};background:{color}14;
                          padding:.18rem .45rem;border-radius:6px;border:1px solid {color}33">
                          {esc(TYPE_LABELS.get(item.get("indicator_type"), item.get("indicator_type")))}
                          · {esc(severity.upper())}
                        </span>
                      </div>
                      <p class="ss-ind-body">{esc(item.get("description") or "No description recorded.")}</p>
                      <div class="ss-muted">Source: {esc(item.get("source") or "internal")} ·
                        Last checked {esc(_format_time(item.get("last_checked_at")))} ·
                        {int(item.get("report_count") or 0)} reports</div>
                    </div>
                    """
                )
            st.html(
                f'<div class="ss-muted" style="margin-top:.4rem">Showing {len(items)} of '
                f"{payload.get('total', len(items))} matching indicators.</div>"
            )
    with right:
        st.html(
            """
            <div class="ss-card" style="margin-bottom:.8rem">
              <span class="ss-card-icon">🧩</span>
              <h4>How matching works</h4>
              <p>Exact URL, registered-domain, phone and keyword lookups are checked locally against the
              curated database. Matching is conservative: look-alike domains are handled by the ML
              model and rules, not by guessing at intelligence entries.</p>
            </div>
            """
        )
        st.html(
            """
            <div class="ss-card" style="margin-bottom:.8rem">
              <span class="ss-card-icon">🌐</span>
              <h4>External feeds</h4>
              <p>URLhaus and VirusTotal integrations are optional and disabled by default. When enabled
              by the operator, only the indicator value is sent — never the full message or your identity.</p>
            </div>
            """
        )
        if is_admin():
            st.html(
                """
                <div class="ss-card">
                  <span class="ss-card-icon">🛠️</span>
                  <h4>Administrator</h4>
                  <p>Add, edit and deactivate indicators from the Admin panel. Every change is written to
                  the audit log with the acting account.</p>
                </div>
                """
            )

    st.write("")
    section(
        "Report suspicious content",
        "Reports from users are reviewed by administrators before any indicator is promoted.",
    )
    with st.form("report_form", border=True):
        cols = st.columns([1, 3], gap="small")
        with cols[0]:
            report_kind = st.selectbox("Type", ["url", "sms", "email", "phone", "other"], key="report_kind")
        with cols[1]:
            report_content = st.text_input(
                "Value or short summary",
                key="report_content",
                placeholder="https://… / +91… / short description",
            )
        description = st.text_area(
            "What happened?",
            key="report_description",
            height=90,
            placeholder="Where did you receive it, and what did it ask you to do?",
        )
        submitted = st.form_submit_button("Submit report", type="primary")
    if submitted:
        if not report_content.strip():
            st.warning("Add the value or a short summary first.")
        else:
            try:
                result = backend.report_content(report_kind, report_content.strip(), description.strip())
            except ApiError as exc:
                st.error(exc.detail)
            else:
                st.success(f"Report {result.get('id', '')[:8]} received. An administrator will review it — thank you.")
