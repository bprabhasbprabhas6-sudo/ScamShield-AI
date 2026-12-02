"""Scan history, bookmarks and report exports."""

from __future__ import annotations

import csv
import io
from datetime import datetime

import streamlit as st

from .auth_ui import require_login
from .backend import ApiError
from .navigation import goto, render_flashes
from .state import get_backend
from .ui import attach_content, empty_state, page_header, result_panel, section

KIND_LABELS = {"url": "URL", "sms": "SMS", "email": "Email"}
LEVEL_LABELS = {"low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}
PAGE_SIZE = 10


def _format_time(value: str) -> str:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).strftime("%d %b %Y, %H:%M")
    except ValueError:
        return value


def _csv(items: list[dict]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "created_at", "kind", "risk_level", "risk_score", "label", "preview", "bookmarked"])
    for item in items:
        writer.writerow(
            [
                item["id"],
                item["created_at"],
                item["kind"],
                item["risk_level"],
                item["risk_score"],
                item["label"],
                item["content_preview"],
                item["bookmarked"],
            ]
        )
    return buffer.getvalue().encode("utf-8")


def render() -> None:
    require_login()
    render_flashes()
    backend = get_backend()
    page_header(
        "History & reports",
        "Every scan is stored with its evidence. Filter by type or risk, reopen a report, export a PDF, "
        "or delete data you no longer want retained.",
        kicker="Your workspace",
    )

    with st.container(border=True):
        cols = st.columns([1, 1, 1.6, 0.9], gap="small")
        with cols[0]:
            kind = st.selectbox("Type", ["all", "url", "sms", "email"], key="hist_kind")
        with cols[1]:
            level = st.selectbox("Risk level", ["all", "critical", "high", "medium", "low"], key="hist_level")
        with cols[2]:
            search = st.text_input("Search content", key="hist_search", placeholder="domain, phrase, keyword…")
        with cols[3]:
            bookmarked = st.checkbox("Bookmarked", key="hist_bookmarked")

    page = int(st.session_state.get("hist_page", 0))
    try:
        payload = backend.history(
            limit=PAGE_SIZE,
            offset=page * PAGE_SIZE,
            kind=None if kind == "all" else kind,
            level=None if level == "all" else level,
            search=search.strip() or None,
            bookmarked=bookmarked,
        )
    except ApiError as exc:
        st.error(f"Could not load history: {exc.detail}")
        return

    items = payload.get("items") or []
    total = int(payload.get("total", 0))
    max_page = max((total - 1) // PAGE_SIZE, 0)
    if page > max_page:
        st.session_state["hist_page"] = max_page
        st.rerun()

    head, actions = st.columns([1.4, 1], gap="small")
    with head:
        section(
            f"{total} report{'s' if total != 1 else ''}",
            f"Showing {min(page * PAGE_SIZE + 1, total)}–{min((page + 1) * PAGE_SIZE, total)} of {total}",
        )
    with actions:
        st.write("")
        col_a, col_b = st.columns(2)
        with col_a:
            st.download_button(
                "⬇️ Export CSV",
                data=_csv(items) if items else b"",
                file_name="scamshield-history.csv",
                mime="text/csv",
                width="stretch",
                disabled=not items,
            )
        with col_b:
            if st.button("Refresh", width="stretch"):
                st.rerun()

    if not items:
        empty_state(
            "🗂️",
            "Nothing matches these filters",
            "Clear the filters, or run a new scan from one of the scanner pages.",
        )
        col_a, col_b, _ = st.columns([1, 1, 2])
        with col_a:
            if st.button("Scan a URL", type="primary", width="stretch"):
                goto("URL Scanner")
        with col_b:
            if st.button("Scan a message", width="stretch"):
                goto("Message Scanner")
        return

    table_rows = [
        {
            "Date": _format_time(item["created_at"]),
            "Type": KIND_LABELS.get(item["kind"], item["kind"]),
            "Risk": LEVEL_LABELS.get(item["risk_level"], item["risk_level"]),
            "Score": item["risk_score"],
            "Label": item["label"],
            "Preview": item["content_preview"],
            "★": "★" if item["bookmarked"] else "",
        }
        for item in items
    ]
    st.dataframe(
        table_rows,
        width="stretch",
        hide_index=True,
        column_config={
            "Score": st.column_config.ProgressColumn("Score", min_value=0, max_value=100, format="%d"),
            "Preview": st.column_config.TextColumn("Preview", width="large"),
        },
    )

    st.write("")
    selected = st.selectbox(
        "Open a report",
        options=[item["id"] for item in items],
        format_func=lambda sid: next(
            (
                f"{KIND_LABELS.get(item['kind'], item['kind'])} · {_format_time(item['created_at'])} · "
                f"{item['risk_level'].title()} {item['risk_score']}/100 · {item['content_preview'][:70]}"
                for item in items
                if item["id"] == sid
            ),
            sid,
        ),
        key="hist_selected",
    )

    nav_left, nav_mid, nav_right = st.columns([1, 1, 2])
    with nav_left:
        if st.button("← Previous", width="stretch", disabled=page <= 0):
            st.session_state["hist_page"] = max(page - 1, 0)
            st.session_state.pop("hist_open_scan", None)
            st.rerun()
    with nav_mid:
        if st.button("Next →", width="stretch", disabled=page >= max_page):
            st.session_state["hist_page"] = page + 1
            st.session_state.pop("hist_open_scan", None)
            st.rerun()

    if st.button("Open selected report", type="primary"):
        try:
            scan = backend.scan_detail(selected)
        except ApiError as exc:
            st.error(exc.detail)
        else:
            st.session_state["hist_open_scan"] = attach_content(scan)

    scan = st.session_state.get("hist_open_scan")
    if scan:
        st.write("")
        st.html('<div class="ss-divider"></div>')
        result_panel(scan, backend, key_prefix="hist", allow_delete=True)

    st.write("")
    with st.expander("Danger zone · delete all scan history"):
        st.html(
            '<div class="ss-muted">This permanently removes every scan and report from your account. '
            "It cannot be undone. Investigators cannot recover deleted scans through this app.</div>"
        )
        confirm = st.checkbox("I understand this permanently deletes all my scans", key="hist_confirm_delete")
        if st.button("Delete all my scans", disabled=not confirm, type="secondary"):
            try:
                result = backend.delete_all_scans()
            except ApiError as exc:
                st.error(exc.detail)
            else:
                st.session_state.pop("hist_open_scan", None)
                st.session_state["hist_page"] = 0
                st.success(f"Deleted {result.get('deleted', 0)} scans.")
                st.rerun()
