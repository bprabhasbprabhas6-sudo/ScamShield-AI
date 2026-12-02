"""Authenticated dashboard: metrics, trends and recent scans."""

from __future__ import annotations

from datetime import datetime

import plotly.graph_objects as go
import streamlit as st

from .auth_ui import require_login
from .backend import ApiError
from .navigation import goto, render_flashes
from .state import get_backend
from .theme import LEVEL_COLORS
from .ui import attach_content, empty_state, esc, page_header, result_panel, section, stat_card

KIND_LABELS = {"url": "URL", "sms": "SMS", "email": "Email"}


def _daily_chart(daily: list[dict]) -> go.Figure:
    labels = [datetime.fromisoformat(d["date"]).strftime("%d %b") for d in daily]
    counts = [d["count"] for d in daily]
    high = [d["high_risk"] for d in daily]
    fig = go.Figure()
    fig.add_trace(
        go.Bar(
            x=labels,
            y=counts,
            name="All scans",
            marker={"color": "#c7d7fe", "cornerradius": 4},
            hovertemplate="%{x}: %{y} scans<extra></extra>",
        )
    )
    fig.add_trace(
        go.Scatter(
            x=labels,
            y=high,
            name="High / critical",
            mode="lines+markers",
            line={"color": "#dc2626", "width": 2.4},
            marker={"size": 6},
            hovertemplate="%{x}: %{y} high-risk<extra></extra>",
        )
    )
    fig.update_layout(
        height=260,
        margin={"l": 6, "r": 6, "t": 8, "b": 6},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        hovermode="x unified",
        legend={"orientation": "h", "y": 1.12, "x": 0, "font": {"size": 11}},
        xaxis={"showgrid": False, "tickfont": {"size": 10, "color": "#64748b"}},
        yaxis={"showgrid": True, "gridcolor": "#eef2f7", "zeroline": False, "tickfont": {"size": 10}},
        bargap=0.45,
    )
    return fig


def _level_donut(by_level: dict) -> go.Figure:
    order = ["low", "medium", "high", "critical"]
    labels = [label.title() for label in order]
    values = [by_level.get(label, 0) for label in order]
    colors = [LEVEL_COLORS[label] for label in order]
    if not any(values):
        values, labels, colors = [1], ["No scans yet"], ["#e2e8f0"]
    fig = go.Figure(
        go.Pie(
            labels=labels,
            values=values,
            hole=0.62,
            marker={"colors": colors, "line": {"width": 2, "color": "#ffffff"}},
            textinfo="percent" if any(values) else "none",
            hovertemplate="%{label}: %{value} scans<extra></extra>",
            sort=False,
        )
    )
    fig.update_layout(
        height=250,
        margin={"l": 4, "r": 4, "t": 4, "b": 18},
        paper_bgcolor="rgba(0,0,0,0)",
        showlegend=True,
        legend={"orientation": "h", "y": -0.05, "x": 0.5, "xanchor": "center", "font": {"size": 10}},
    )
    return fig


def _top_indicators(rows: list[dict]) -> go.Figure:
    labels = [row["title"] for row in rows][::-1]
    values = [row["count"] for row in rows][::-1]
    fig = go.Figure(
        go.Bar(
            x=values,
            y=labels,
            orientation="h",
            marker={"color": "#0d9488", "cornerradius": 4},
            hovertemplate="%{y}: %{x} times<extra></extra>",
        )
    )
    fig.update_layout(
        height=max(190, 34 * len(labels)),
        margin={"l": 4, "r": 12, "t": 6, "b": 4},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis={"showgrid": True, "gridcolor": "#eef2f7", "tickfont": {"size": 10}},
        yaxis={"tickfont": {"size": 10, "color": "#334155"}},
    )
    return fig


def render() -> None:
    require_login()
    render_flashes()
    backend = get_backend()
    page_header(
        "Your security dashboard",
        "Scan volume, risk mix and the signals appearing most often across your reports. "
        "Use it to spot repeat campaigns targeting you.",
        kicker="Overview",
    )
    try:
        stats = backend.stats()
    except ApiError as exc:
        st.error(f"Could not load dashboard: {exc.detail}")
        return

    cols = st.columns(4, gap="medium")
    with cols[0]:
        stat_card("Total scans", stats.get("total_scans", 0), "All time", "#1d4ed8")
    with cols[1]:
        stat_card(
            "High / critical",
            f"{stats.get('by_level', {}).get('high', 0) + stats.get('by_level', {}).get('critical', 0)}",
            f"{stats.get('high_risk_rate', 0):.0%} of scans · warning rate",
            "#dc2626",
        )
    with cols[2]:
        stat_card("Last 7 days", stats.get("scans_last_7_days", 0), "Scans run this week", "#0d9488")
    with cols[3]:
        stat_card("Average score", f"{stats.get('average_score', 0):.0f}", "Out of 100", "#d97706")

    st.write("")
    left, right = st.columns([1.7, 1], gap="large")
    with left:
        section("Scan activity", "Fourteen-day trend with high-risk scans highlighted")
        st.plotly_chart(
            _daily_chart(stats.get("daily") or []),
            width="stretch",
            config={"displayModeBar": False},
        )
    with right:
        section("Risk mix", "Distribution across all your scans")
        st.plotly_chart(
            _level_donut(stats.get("by_level") or {}),
            width="stretch",
            config={"displayModeBar": False},
        )

    st.write("")
    left2, right2 = st.columns([1, 1], gap="large")
    with left2:
        section("Most frequent indicators", "What keeps showing up in your scans")
        top = stats.get("top_indicators") or []
        if top:
            st.plotly_chart(
                _top_indicators(top),
                width="stretch",
                config={"displayModeBar": False},
            )
        else:
            empty_state("🧭", "No indicators yet", "Run a scan and the recurring signals will appear here.")
    with right2:
        section("Scan mix", "Which content types you check most")
        by_kind = stats.get("by_kind") or {}
        for kind, count in by_kind.items():
            total = sum(by_kind.values()) or 1
            pct = count / total
            color = {"url": "#1d4ed8", "sms": "#0d9488", "email": "#7c3aed"}.get(kind, "#64748b")
            st.html(
                f"""
                <div style="display:flex;justify-content:space-between;font-size:.84rem;color:#334155;margin:.45rem 0 .2rem">
                  <span><b>{esc(KIND_LABELS.get(kind, kind))}</b></span><span>{count} · {pct:.0%}</span>
                </div>
                <div style="height:9px;border-radius:6px;background:#edf2f7;overflow:hidden">
                  <div style="height:100%;width:{pct * 100:.1f}%;background:{color};border-radius:6px"></div>
                </div>
                """
            )
        st.html(
            '<div class="ss-quote" style="margin-top:1rem">Tip: forward suspicious SMS and email to a '
            "trusted contact who is not targeted. A second pair of eyes breaks the urgency effect.</div>"
        )

    st.write("")
    section("Recent scans", "Open a report to review the evidence or download a PDF")
    recent = stats.get("recent_scans") or []
    if not recent:
        empty_state(
            "🔍",
            "No scans yet",
            "Start with a link you are unsure about, or paste a suspicious SMS. Results are saved to your history.",
        )
        col_a, col_b, _ = st.columns([1, 1, 2])
        with col_a:
            if st.button("Scan a URL", type="primary", width="stretch"):
                goto("URL Scanner")
        with col_b:
            if st.button("Scan a message", width="stretch"):
                goto("Message Scanner")
    else:
        selected = st.selectbox(
            "Open a recent report",
            options=[scan["id"] for scan in recent],
            format_func=lambda sid: next(
                (
                    f"{KIND_LABELS.get(s['kind'], s['kind'])} · "
                    f"{datetime.fromisoformat(s['created_at'].replace('Z', '+00:00')).strftime('%d %b %H:%M')} · "
                    f"{s['risk_level'].title()} {s['risk_score']}/100 · {s['content_preview'][:60]}"
                    for s in recent
                    if s["id"] == sid
                ),
                sid,
            ),
            key="dash_recent_select",
        )
        if st.button("Open selected report", type="primary"):
            try:
                scan = backend.scan_detail(selected)
            except ApiError as exc:
                st.error(exc.detail)
            else:
                st.session_state["_dash_scan"] = attach_content(scan)
        scan = st.session_state.get("_dash_scan")
        if scan:
            st.write("")
            result_panel(scan, backend, key_prefix="dash", show_feedback=True)

    notifications = None
    try:
        notifications = backend.notifications()
    except ApiError:
        notifications = None
    if notifications and notifications.get("items"):
        unread = notifications.get("unread", 0)
        with st.expander(f"🔔 Notifications ({unread} unread)", expanded=False):
            for item in notifications["items"]:
                created = datetime.fromisoformat(item["created_at"].replace("Z", "+00:00")).strftime("%d %b %H:%M")
                color = {"danger": "#dc2626", "warning": "#d97706"}.get(item.get("level", ""), "#1d4ed8")
                st.html(
                    f'<div class="ss-ind" style="border-left-color:{color}">'
                    f'<p class="ss-ind-title">{esc(item["title"])}</p>'
                    f'<p class="ss-ind-body">{esc(item["body"])}</p>'
                    f'<div class="ss-muted">{esc(created)}</div></div>'
                )
            if unread and st.button("Mark all as read"):
                try:
                    backend.mark_notifications_read()
                except ApiError as exc:
                    st.error(exc.detail)
                else:
                    st.rerun()

    st.html(
        f'<div class="ss-footer">Risk mix · low {stats.get("by_level", {}).get("low", 0)} · '
        f"medium {stats.get('by_level', {}).get('medium', 0)} · "
        f"high {stats.get('by_level', {}).get('high', 0)} · "
        f"critical {stats.get('by_level', {}).get('critical', 0)}. "
        "A high score is a warning, not proof of fraud.</div>"
    )
