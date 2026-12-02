"""Reusable UI components."""

from __future__ import annotations

import html as html_lib
from datetime import datetime, timezone

import plotly.graph_objects as go
import streamlit as st

from .backend import ApiError
from .theme import (
    SEVERITY_COLORS,
    category_label,
    level_bg,
    level_color,
    level_label,
)

KIND_LABELS = {"url": "Website URL", "sms": "SMS / message", "email": "Email"}


def esc(value: object) -> str:
    return html_lib.escape(str(value if value is not None else ""))


def section(title: str, subtitle: str | None = None) -> None:
    st.html(
        f'<div class="ss-section-title">{esc(title)}</div>'
        + (f'<div class="ss-section-sub">{esc(subtitle)}</div>' if subtitle else "")
    )


def page_header(title: str, subtitle: str, kicker: str = "ScamShield AI") -> None:
    st.html(
        f"""
        <div style="margin-bottom:1.1rem">
          <div class="ss-kicker">{esc(kicker)}</div>
          <div style="font-size:1.7rem;font-weight:780;color:#0f172a;letter-spacing:-.025em;line-height:1.15;margin:.2rem 0 .3rem">
            {esc(title)}
          </div>
          <div style="color:#475569;font-size:.94rem;max-width:760px;line-height:1.55">{esc(subtitle)}</div>
        </div>
        """
    )


def stat_card(label: str, value: object, hint: str = "", accent: str = "#1d4ed8") -> None:
    st.html(
        f"""
        <div class="ss-card" style="padding:.9rem 1rem;border-top:3px solid {accent}">
          <div class="ss-stat-label">{esc(label)}</div>
          <div class="ss-stat" style="margin-top:.2rem">{esc(value)}</div>
          {f'<div class="ss-muted" style="margin-top:.15rem">{esc(hint)}</div>' if hint else ""}
        </div>
        """
    )


def empty_state(icon: str, title: str, body: str) -> None:
    st.html(
        f"""
        <div class="ss-card" style="text-align:center;padding:2.2rem 1.5rem">
          <div style="font-size:2rem">{icon}</div>
          <h4 style="margin-top:.5rem">{esc(title)}</h4>
          <p style="max-width:520px;margin:0 auto">{esc(body)}</p>
        </div>
        """
    )


def risk_pill(level: str, score: int | None = None) -> str:
    level = (level or "unknown").lower()
    color = level_color(level)
    label = level_label(level)
    score_html = f" · {score}/100" if score is not None else ""
    return (
        f'<span class="ss-badge" style="background:{level_bg(level)};color:{color};border:1px solid {color}33">'
        f'<span class="dot" style="background:{color}"></span>{esc(label)}{score_html}</span>'
    )


def risk_gauge(score: int, level: str, height: int = 190) -> go.Figure:
    color = level_color(level)
    remaining = max(100 - int(score), 0)
    fig = go.Figure(
        go.Pie(
            values=[max(int(score), 0), remaining],
            hole=0.74,
            sort=False,
            direction="clockwise",
            rotation=0,
            marker={"colors": [color, "#e8edf5"], "line": {"width": 0}},
            textinfo="none",
            hoverinfo="skip",
            showlegend=False,
        )
    )
    fig.update_layout(
        height=height,
        margin={"l": 6, "r": 6, "t": 6, "b": 6},
        paper_bgcolor="rgba(0,0,0,0)",
        annotations=[
            dict(
                text=f"<b>{int(score)}</b><br><span style='font-size:11px;color:#64748b'>out of 100</span>",
                x=0.5,
                y=0.5,
                showarrow=False,
                font={"size": 30, "color": color},
            )
        ],
    )
    return fig


def severity_chip(severity: str) -> str:
    color = SEVERITY_COLORS.get((severity or "").lower(), "#64748b")
    return (
        f'<span class="ss-ind-meta" style="color:{color};background:{color}14;'
        f'padding:.18rem .45rem;border-radius:6px;border:1px solid {color}33">{esc(severity)}</span>'
    )


def indicator_list(indicators: list[dict]) -> None:
    if not indicators:
        st.html(
            '<div class="ss-card"><h4>No suspicious indicators detected</h4>'
            "<p>No deterministic rule or intelligence record matched this content. "
            "Absence of indicators does not guarantee safety — verify anything involving money or credentials.</p></div>"
        )
        return
    parts = []
    for ind in indicators:
        color = SEVERITY_COLORS.get((ind.get("severity") or "").lower(), "#64748b")
        evidence = f'<div class="ss-evidence">{esc(ind.get("evidence"))}</div>' if ind.get("evidence") else ""
        source = f'<span class="ss-muted"> · source: {esc(ind.get("source"))}</span>' if ind.get("source") else ""
        parts.append(
            f"""
            <div class="ss-ind" style="border-left-color:{color}">
              <div style="display:flex;justify-content:space-between;gap:.6rem;align-items:flex-start;flex-wrap:wrap">
                <p class="ss-ind-title">{esc(ind.get("title"))}</p>
                {severity_chip(ind.get("severity", "info"))}
              </div>
              <p class="ss-ind-body">{esc(ind.get("explanation"))}</p>
              {evidence}
              <div class="ss-muted" style="margin-top:.35rem">
                {esc(category_label(ind.get("category", "other")))}{source}
              </div>
            </div>
            """
        )
    st.html("".join(parts))


def breakdown_chart(breakdown: dict, height: int = 150) -> go.Figure:
    ml = float(breakdown.get("ml_component", 0))
    rules = float(breakdown.get("rule_component", 0))
    intel = float(breakdown.get("intel_component", 0))
    fig = go.Figure()
    for label, value, color in (
        ("Machine learning (max 55)", ml, "#1d4ed8"),
        ("Detection rules (max 30)", rules, "#0d9488"),
        ("Threat intelligence (max 15)", intel, "#dc2626"),
    ):
        fig.add_trace(
            go.Bar(
                x=[value],
                y=[label],
                orientation="h",
                marker={"color": color, "cornerradius": 5},
                text=[f"{value:.0f}"],
                textposition="inside",
                insidetextanchor="end",
                hovertemplate=f"{label}: {value:.1f}<extra></extra>",
            )
        )
    fig.update_layout(
        barmode="stack",
        height=height,
        showlegend=False,
        margin={"l": 4, "r": 4, "t": 4, "b": 4},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis={"range": [0, 100], "showgrid": False, "visible": False},
        yaxis={"showgrid": False, "tickfont": {"size": 10, "color": "#475569"}},
    )
    return fig


def contribution_chart(contributions: list[dict], title: str = "What influenced the model") -> None:
    if not contributions:
        return
    ordered = sorted(contributions, key=lambda c: abs(c.get("contribution", 0)), reverse=True)[:7]
    labels = [str(c.get("label") or c.get("token") or c.get("feature")) for c in ordered]
    values = [float(c.get("contribution", 0)) for c in ordered]
    colors = ["#dc2626" if v > 0 else "#059669" for v in values]
    fig = go.Figure(
        go.Bar(
            x=values,
            y=labels,
            orientation="h",
            marker={"color": colors, "cornerradius": 4},
            hovertemplate="%{y}: %{x:.3f}<extra></extra>",
        )
    )
    fig.update_layout(
        height=280,
        margin={"l": 4, "r": 8, "t": 8, "b": 4},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis={
            "showgrid": True,
            "gridcolor": "#eef2f7",
            "zeroline": True,
            "zerolinecolor": "#94a3b8",
            "tickfont": {"size": 10},
        },
        yaxis={"autorange": "reversed", "tickfont": {"size": 10, "color": "#334155"}},
        showlegend=False,
        title={"text": title, "font": {"size": 12, "color": "#475569"}, "x": 0, "xanchor": "left"},
    )
    st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})


def highlight_message(text: str, spans: list[dict]) -> str:
    if not spans:
        return esc(text)
    parts: list[str] = []
    cursor = 0
    for span in spans:
        start = max(int(span.get("start", 0)), 0)
        end = min(int(span.get("end", 0)), len(text))
        if start < cursor or end <= start:
            continue
        parts.append(esc(text[cursor:start]))
        color = SEVERITY_COLORS.get((span.get("severity") or "").lower(), "#64748b")
        title = esc(span.get("label", "flag"))
        parts.append(
            f'<mark class="ss-hl" style="background:{color}22;border-bottom:2px solid {color}" '
            f'title="{title}">{esc(text[start:end])}</mark>'
        )
        cursor = end
    parts.append(esc(text[cursor:]))
    return "".join(parts)


def scan_header(scan: dict) -> str:
    result = scan.get("result") or {}
    level = result.get("risk_level", "unknown")
    created = scan.get("created_at", "")
    try:
        created = (
            datetime.fromisoformat(created.replace("Z", "+00:00"))
            .astimezone(timezone.utc)
            .strftime("%d %b %Y · %H:%M UTC")
        )
    except ValueError:
        pass
    return f"""
    <div style="display:flex;justify-content:space-between;gap:1rem;flex-wrap:wrap;align-items:flex-start">
      <div>
        <div class="ss-kicker">{esc(KIND_LABELS.get(scan.get("kind"), scan.get("kind")))}</div>
        <div style="font-size:1.05rem;font-weight:700;color:#0f172a;margin:.15rem 0 .35rem">
          {esc(scan.get("content_preview", "")[:160])}
        </div>
        <div class="ss-muted">{esc(created)} · ID {esc(scan.get("id", "")[:10])}</div>
      </div>
      <div>{risk_pill(level, result.get("risk_score"))}</div>
    </div>
    """


def _bucket_scan(backend, scan: dict, key_prefix: str) -> None:
    scan_id = scan.get("id")
    if not scan_id:
        return
    cache = st.session_state.setdefault("_pdf_cache", {})
    if scan_id not in cache:
        try:
            cache[scan_id] = backend.scan_pdf(scan_id)
        except ApiError:
            cache[scan_id] = b""
    data = cache.get(scan_id) or b""
    if data:
        st.download_button(
            "⬇️ Download PDF report",
            data=data,
            file_name=f"scamshield-report-{scan_id[:8]}.pdf",
            mime="application/pdf",
            key=f"{key_prefix}_pdf_{scan_id}",
            width="stretch",
        )


def result_panel(
    scan: dict,
    backend,
    *,
    key_prefix: str = "res",
    allow_delete: bool = False,
    show_feedback: bool = True,
    compact: bool = False,
) -> None:
    result = scan.get("result") or {}
    details = scan.get("details") or {}
    level = result.get("risk_level", "unknown")
    score = int(result.get("risk_score", 0))

    st.html(scan_header(scan))
    st.write("")

    left, right = st.columns([1, 2.15], gap="large")
    with left:
        with st.container(border=True):
            st.plotly_chart(risk_gauge(score, level), width="stretch", config={"displayModeBar": False})
            st.html(f'<div style="text-align:center;margin-top:-.4rem">{risk_pill(level, score)}</div>')
            st.write("")
            st.html(
                f"""
                <div style="display:flex;justify-content:space-between;font-size:.8rem;color:#475569;padding:.25rem 0">
                  <span>Model probability</span><b>{float(result.get("ml_probability") or 0):.0%}</b>
                </div>
                <div style="display:flex;justify-content:space-between;font-size:.8rem;color:#475569;padding:.25rem 0">
                  <span>Classification</span><b>{esc(result.get("label", "n/a"))}</b>
                </div>
                <div style="display:flex;justify-content:space-between;font-size:.8rem;color:#475569;padding:.25rem 0">
                  <span>Model</span><b>{esc(result.get("model_version") or "heuristic")}</b>
                </div>
                """
            )
            st.write("")
            _bucket_scan(backend, scan, key_prefix)
            bookmarked = bool(scan.get("bookmarked"))
            if st.button(
                "★ Bookmarked" if bookmarked else "☆ Bookmark report",
                key=f"{key_prefix}_bm_{scan.get('id')}",
                width="stretch",
            ):
                try:
                    new_state = backend.bookmark(scan["id"])
                except ApiError as exc:
                    st.error(exc.detail)
                else:
                    scan["bookmarked"] = new_state.get("bookmarked", not bookmarked)
                    st.rerun()
            if allow_delete:
                if st.button("🗑️ Delete scan", key=f"{key_prefix}_del_{scan.get('id')}", width="stretch"):
                    try:
                        backend.delete_scan(scan["id"])
                    except ApiError as exc:
                        st.error(exc.detail)
                    else:
                        st.session_state.pop("last_scan", None)
                        st.session_state["_flash"] = "Scan deleted."
                        st.rerun()

    with right:
        with st.container(border=True):
            st.html('<div class="ss-kicker">Assessment</div>')
            st.html(
                f'<p style="font-size:.93rem;line-height:1.65;color:#1e293b;margin:.3rem 0 .2rem">'
                f"{esc(result.get('explanation', ''))}</p>"
            )
            st.plotly_chart(
                breakdown_chart(result.get("breakdown") or {}), width="stretch", config={"displayModeBar": False}
            )
            st.html(
                '<div class="ss-muted">Score = ML probability × 55 + rule evidence (30 max) + '
                "threat-intelligence match (15). A high score is a warning, not proof of fraud.</div>"
            )

        if not compact:
            tab_ind, tab_actions, tab_details = st.tabs(
                [f"Indicators ({len(scan.get('indicators') or [])})", "Safety actions", "Evidence & details"]
            )
            with tab_ind:
                indicator_list(scan.get("indicators") or [])
            with tab_actions:
                actions = result.get("recommendations") or []
                if actions:
                    st.html(
                        "".join(
                            f'<div class="ss-ind" style="border-left-color:#1d4ed8"><p class="ss-ind-body" '
                            f'style="margin:0">✅ {esc(action)}</p></div>'
                            for action in actions
                        )
                    )
                else:
                    st.info("No specific actions generated.")
                st.html(
                    '<div class="ss-quote" style="margin-top:.6rem">If money has already left your account, '
                    "contact your bank immediately and report the incident to your national cybercrime portal.</div>"
                )
            with tab_details:
                _details_block(scan.get("kind"), details)

    if show_feedback and not compact:
        _feedback_block(scan, backend, key_prefix)


def _details_block(kind: str, details: dict) -> None:
    if kind == "url":
        url = details.get("url") or {}
        network = details.get("network") or {}
        col_a, col_b = st.columns(2)
        with col_a:
            st.html(
                f"""
                <div class="ss-card" style="margin-bottom:.6rem">
                  <div class="ss-kicker">Parsed URL</div>
                  <p style="margin-top:.35rem"><b>Host</b><br>{esc(url.get("host"))}</p>
                  <p><b>Registered domain</b><br>{esc(url.get("registrable_domain"))}</p>
                  <p><b>Path</b><br>{esc(url.get("path") or "/")}</p>
                  <p><b>HTTPS</b><br>{"Yes" if url.get("uses_https") else "No"}</p>
                </div>
                """
            )
        with col_b:
            resolves = network.get("resolves")
            st.html(
                f"""
                <div class="ss-card" style="margin-bottom:.6rem">
                  <div class="ss-kicker">Network inspection</div>
                  <p style="margin-top:.35rem"><b>DNS resolution</b><br>
                    {"Resolves" if resolves else ("Does not resolve" if resolves is False else "Not checked")}</p>
                  <p><b>Addresses</b><br>{esc(", ".join(network.get("resolved_ips") or []) or "—")}</p>
                  <p><b>Live fetch</b><br>{"Enabled" if network.get("fetch_enabled") else "Disabled (safe default)"}</p>
                  <p><b>Blocked</b><br>{esc(network.get("blocked_reason") or "No")}</p>
                </div>
                """
            )
        if network.get("error"):
            st.warning(f"Inspection note: {network['error']}")
        contribution_chart(details.get("features") and details.get("feature_contributions") or [], "")
    else:
        stats = details.get("text_stats") or {}
        highlighted = details.get("highlighted") or []
        st.html('<div class="ss-kicker">Message with flagged phrases</div>')
        st.html(f'<div class="ss-message">{highlight_message(_content_from_scan(details, stats), highlighted)}</div>')
        cols = st.columns(4)
        for col, (label, value) in zip(
            cols,
            (
                ("Words", stats.get("words", 0)),
                ("Links", stats.get("url_count", 0)),
                ("Exclamations", stats.get("exclamations", 0)),
                ("Money mentions", stats.get("money_mentions", 0)),
            ),
            strict=False,
        ):
            with col:
                st.html(
                    f'<div class="ss-card" style="padding:.7rem .85rem;text-align:center">'
                    f'<div class="ss-stat" style="font-size:1.2rem">{esc(value)}</div>'
                    f'<div class="ss-stat-label">{esc(label)}</div></div>'
                )
        if details.get("extracted_urls"):
            st.html(
                '<div class="ss-kicker" style="margin-top:.8rem">Links found in the message</div>'
                + "".join(f'<div class="ss-evidence">{esc(u)}</div>' for u in details["extracted_urls"])
            )
        contribution_chart(details.get("text_contributions") or [], "Model token contributions")
    intel_hits = details.get("intel_hits") or []
    if intel_hits:
        st.html('<div class="ss-kicker" style="margin-top:.8rem">Threat-intelligence matches</div>')
        for hit in intel_hits:
            st.html(
                f'<div class="ss-ind" style="border-left-color:#dc2626">'
                f'<p class="ss-ind-title">{esc(hit.get("source"))} · {esc(hit.get("type"))}</p>'
                f'<p class="ss-ind-body">{esc(hit.get("description"))}</p>'
                f'<div class="ss-evidence">{esc(hit.get("value"))}</div></div>'
            )


def _content_from_scan(details: dict, stats: dict) -> str:
    return details.get("_content") or stats.get("_text") or ""


def attach_content(scan: dict) -> dict:
    """Make the raw content available to the details renderer."""
    details = scan.get("details")
    if isinstance(details, dict) and scan.get("content"):
        details["_content"] = scan["content"]
    return scan


def _feedback_block(scan: dict, backend, key_prefix: str) -> None:
    with st.expander("Was this assessment accurate? Send feedback"):
        existing = scan.get("feedback") or []
        if existing:
            for item in existing[:2]:
                verdict = item.get("verdict_correct")
                tag = "👍 Accurate" if verdict else ("👎 Incorrect" if verdict is False else "🤔 Unsure")
                st.html(
                    f'<div class="ss-muted">Your earlier feedback: {esc(tag)} · '
                    f"{'★' * int(item.get('rating', 0))} · {esc(item.get('comment', ''))}</div>"
                )
        with st.form(f"{key_prefix}_fb_{scan.get('id')}", border=False):
            rating = st.slider("Rating", 1, 5, 4, key=f"{key_prefix}_rating_{scan.get('id')}")
            verdict = st.radio(
                "Was the result correct?",
                ["Yes, accurate", "No, incorrect", "Not sure"],
                horizontal=True,
                key=f"{key_prefix}_verdict_{scan.get('id')}",
            )
            comment = st.text_area("Comment (optional)", key=f"{key_prefix}_comment_{scan.get('id')}", height=80)
            submitted = st.form_submit_button("Submit feedback", type="primary")
        if submitted:
            verdict_map = {"Yes, accurate": True, "No, incorrect": False, "Not sure": None}
            try:
                backend.feedback(scan.get("id"), rating, verdict_map[verdict], comment)
            except ApiError as exc:
                st.error(exc.detail)
            else:
                st.success("Thank you — feedback helps tune the detection rules.")


def disclaimer() -> None:
    st.html(
        '<div class="ss-footer">ScamShield AI combines machine-learning classification, transparent rules and '
        "threat-intelligence records. Scores are evidence-weighted warnings, not proof of fraud. "
        "Never share OTPs, PINs or passwords with anyone.</div>"
    )
