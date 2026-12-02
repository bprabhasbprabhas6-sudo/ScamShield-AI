"""Administrator console: users, threats, feedback, reports and audit logs."""

from __future__ import annotations

import json
from datetime import datetime

import streamlit as st

from .auth_ui import require_login
from .backend import ApiError
from .pages_dashboard import _daily_chart, _level_donut, _top_indicators
from .state import current_user, get_backend, is_admin
from .ui import empty_state, page_header, section, stat_card

TYPE_LABELS = {"domain": "Domain", "url": "URL", "phone": "Phone", "keyword": "Keyword"}
SEVERITIES = ["low", "medium", "high", "critical"]
FEEDBACK_STATUSES = ["new", "reviewed", "resolved", "rejected"]
REPORT_STATUSES = ["open", "triaged", "resolved", "rejected"]


def _format_time(value: str | None) -> str:
    if not value:
        return "—"
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).strftime("%d %b %Y, %H:%M")
    except ValueError:
        return value


def _overview(backend) -> None:
    try:
        stats = backend.admin_overview()
    except ApiError as exc:
        st.error(f"Could not load admin overview: {exc.detail}")
        return
    users = stats.get("users") or {}
    threats = stats.get("threats") or {}
    cols = st.columns(4, gap="medium")
    with cols[0]:
        stat_card("Total users", users.get("total", 0), f"{users.get('active', 0)} active", "#1d4ed8")
    with cols[1]:
        stat_card("Administrators", users.get("admins", 0), "Privileged accounts", "#7c3aed")
    with cols[2]:
        stat_card(
            "Scans (all users)",
            stats.get("total_scans", 0),
            f"{stats.get('scans_last_7_days', 0)} this week",
            "#0d9488",
        )
    with cols[3]:
        stat_card("Threat indicators", threats.get("active", 0), f"{threats.get('total', 0)} total records", "#dc2626")

    st.write("")
    left, right = st.columns([1.7, 1], gap="large")
    with left:
        section("Platform activity", "Scans across all users, last 14 days")
        st.plotly_chart(_daily_chart(stats.get("daily") or []), width="stretch", config={"displayModeBar": False})
    with right:
        section("Risk mix", "All scans")
        st.plotly_chart(_level_donut(stats.get("by_level") or {}), width="stretch", config={"displayModeBar": False})

    st.write("")
    left2, right2 = st.columns([1.2, 1], gap="large")
    with left2:
        section("Top indicators", "Most frequent signals platform-wide")
        top = stats.get("top_indicators") or []
        if top:
            st.plotly_chart(_top_indicators(top), width="stretch", config={"displayModeBar": False})
        else:
            st.info("No indicators recorded yet.")
    with right2:
        section("User feedback", "Quality signals from scanned users")
        feedback = stats.get("feedback") or {}
        st.html(
            f"""
            <div class="ss-card">
              <div style="display:flex;justify-content:space-between;padding:.35rem 0"><span>Feedback entries</span><b>{feedback.get("count", 0)}</b></div>
              <div style="display:flex;justify-content:space-between;padding:.35rem 0"><span>Average rating</span><b>{feedback.get("average_rating", 0):.2f} / 5</b></div>
              <div style="display:flex;justify-content:space-between;padding:.35rem 0"><span>Verdict accuracy</span>
                <b>{(f"{feedback['verdict_accuracy']:.1%}" if feedback.get("verdict_accuracy") is not None else "—")}</b></div>
              <div style="display:flex;justify-content:space-between;padding:.35rem 0"><span>False-positive reports</span><b>{feedback.get("false_positive_reports", 0)}</b></div>
            </div>
            """
        )


def _users(backend) -> None:
    query = st.text_input("Search users", key="admin_user_query", placeholder="email or name")
    try:
        payload = backend.admin_users(query.strip())
    except ApiError as exc:
        st.error(exc.detail)
        return
    items = payload.get("items") or []
    if not items:
        empty_state("👥", "No users match", "Try a different search.")
        return
    st.dataframe(
        [
            {
                "Name": u.get("full_name"),
                "Email": u.get("email"),
                "Role": u.get("role"),
                "Active": "Yes" if u.get("is_active") else "No",
                "Joined": _format_time(u.get("created_at")),
                "Last login": _format_time(u.get("last_login_at")),
            }
            for u in items
        ],
        width="stretch",
        hide_index=True,
    )
    me = current_user() or {}
    selected = st.selectbox(
        "Manage user",
        options=[u["id"] for u in items],
        format_func=lambda uid: next(
            (
                f"{u['email']} · {u['role']} · {'active' if u['is_active'] else 'disabled'}"
                for u in items
                if u["id"] == uid
            ),
            uid,
        ),
        key="admin_user_selected",
    )
    target = next((u for u in items if u["id"] == selected), {})
    with st.form("admin_user_form", border=True):
        role = st.selectbox(
            "Role",
            ["user", "admin"],
            index=0 if target.get("role") == "user" else 1,
            key="admin_user_role",
        )
        active = st.checkbox("Account active", value=bool(target.get("is_active", True)), key="admin_user_active")
        submitted = st.form_submit_button("Save changes", type="primary")
    if submitted:
        if selected == me.get("id") and not active:
            st.error("You cannot deactivate your own account.")
        else:
            try:
                backend.admin_update_user(selected, role=role, is_active=active)
            except ApiError as exc:
                st.error(exc.detail)
            else:
                st.success("User updated.")
                st.rerun()


def _threats(backend) -> None:
    section("Threat indicators", "Curated domains, URLs, phone numbers and keywords")
    filter_cols = st.columns([1, 2, 1], gap="small")
    with filter_cols[0]:
        filter_type = st.selectbox("Type", ["all"] + list(TYPE_LABELS), key="admin_threat_type")
    with filter_cols[1]:
        search = st.text_input("Search", key="admin_threat_search", placeholder="value or description")
    with filter_cols[2]:
        active_only = st.checkbox("Active only", value=True, key="admin_threat_active_only")
    try:
        payload = backend.admin_threats(
            indicator_type=None if filter_type == "all" else filter_type,
            q=search.strip() or None,
            active_only=active_only,
            limit=100,
        )
    except ApiError as exc:
        st.error(exc.detail)
        return
    items = payload.get("items") or []
    if items:
        st.dataframe(
            [
                {
                    "Value": item.get("value"),
                    "Type": TYPE_LABELS.get(item.get("indicator_type"), item.get("indicator_type")),
                    "Severity": item.get("severity"),
                    "Active": "Yes" if item.get("is_active") else "No",
                    "Source": item.get("source"),
                    "Last checked": _format_time(item.get("last_checked_at")),
                }
                for item in items
            ],
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("No indicators match this filter.")

    create_tab, edit_tab = st.tabs(["Add indicator", "Edit selected"])
    with create_tab:
        with st.form("admin_threat_create", border=True):
            cols = st.columns([1, 2], gap="small")
            with cols[0]:
                new_type = st.selectbox("Type", list(TYPE_LABELS), key="admin_new_type")
            with cols[1]:
                new_value = st.text_input("Value", key="admin_new_value", placeholder="evil-login.top")
            new_description = st.text_area("Description", key="admin_new_desc", height=80)
            cols2 = st.columns(3, gap="small")
            with cols2[0]:
                new_severity = st.selectbox("Severity", SEVERITIES, index=2, key="admin_new_severity")
            with cols2[1]:
                new_source = st.text_input("Source", value="local-threat-db", key="admin_new_source")
            with cols2[2]:
                new_active = st.checkbox("Active", value=True, key="admin_new_active")
            submitted = st.form_submit_button("Add indicator", type="primary")
        if submitted:
            if not new_value.strip():
                st.warning("Enter a value.")
            else:
                try:
                    backend.admin_create_threat(
                        indicator_type=new_type,
                        value=new_value.strip(),
                        description=new_description.strip(),
                        severity=new_severity,
                        source_name=new_source.strip() or "local-threat-db",
                        is_active=new_active,
                    )
                except ApiError as exc:
                    st.error(exc.detail)
                else:
                    st.success("Indicator saved.")
                    st.rerun()

    with edit_tab:
        if not items:
            st.info("Nothing to edit with the current filter.")
        else:
            selected = st.selectbox(
                "Indicator",
                options=[item["id"] for item in items],
                format_func=lambda tid: next(
                    (
                        f"{TYPE_LABELS.get(i.get('indicator_type'), i.get('indicator_type'))}: {i.get('value')}"
                        for i in items
                        if i["id"] == tid
                    ),
                    tid,
                ),
                key="admin_threat_selected",
            )
            target = next((i for i in items if i["id"] == selected), {})
            with st.form("admin_threat_edit", border=True):
                cols = st.columns([1, 2], gap="small")
                with cols[0]:
                    edit_type = st.selectbox(
                        "Type",
                        list(TYPE_LABELS),
                        index=list(TYPE_LABELS).index(target.get("indicator_type", "domain"))
                        if target.get("indicator_type") in TYPE_LABELS
                        else 0,
                        key="admin_edit_type",
                    )
                with cols[1]:
                    edit_value = st.text_input("Value", value=target.get("value", ""), key="admin_edit_value")
                edit_description = st.text_area(
                    "Description", value=target.get("description", ""), key="admin_edit_desc", height=80
                )
                cols2 = st.columns(3, gap="small")
                with cols2[0]:
                    edit_severity = st.selectbox(
                        "Severity",
                        SEVERITIES,
                        index=SEVERITIES.index(target.get("severity", "high"))
                        if target.get("severity") in SEVERITIES
                        else 2,
                        key="admin_edit_severity",
                    )
                with cols2[1]:
                    edit_source = st.text_input(
                        "Source", value=target.get("source") or "local-threat-db", key="admin_edit_source"
                    )
                with cols2[2]:
                    edit_active = st.checkbox(
                        "Active", value=bool(target.get("is_active", True)), key="admin_edit_active"
                    )
                saved = st.form_submit_button("Save indicator", type="primary")
            if saved:
                try:
                    backend.admin_update_threat(
                        selected,
                        indicator_type=edit_type,
                        value=edit_value.strip(),
                        description=edit_description.strip(),
                        severity=edit_severity,
                        source_name=edit_source.strip() or "local-threat-db",
                        is_active=edit_active,
                    )
                except ApiError as exc:
                    st.error(exc.detail)
                else:
                    st.success("Indicator updated.")
                    st.rerun()
            confirm = st.checkbox("Confirm deletion of this indicator", key="admin_threat_confirm")
            if st.button("Delete indicator", disabled=not confirm):
                try:
                    backend.admin_delete_threat(selected)
                except ApiError as exc:
                    st.error(exc.detail)
                else:
                    st.success("Indicator deleted.")
                    st.rerun()


def _feedback(backend) -> None:
    status = st.selectbox("Status", ["all"] + FEEDBACK_STATUSES, key="admin_feedback_filter")
    try:
        payload = backend.admin_feedback(None if status == "all" else status)
    except ApiError as exc:
        st.error(exc.detail)
        return
    items = payload.get("items") or []
    if not items:
        empty_state("📝", "No feedback", "Feedback submitted from scan reports will appear here.")
        return
    st.dataframe(
        [
            {
                "Rating": item.get("rating"),
                "Verdict": "Correct"
                if item.get("verdict_correct")
                else ("Incorrect" if item.get("verdict_correct") is False else "Unsure"),
                "Status": item.get("status"),
                "Comment": item.get("comment"),
                "Created": _format_time(item.get("created_at")),
            }
            for item in items
        ],
        width="stretch",
        hide_index=True,
    )
    selected = st.selectbox(
        "Update feedback",
        options=[item["id"] for item in items],
        format_func=lambda fid: next(
            (
                f"{i.get('rating')}★ · {i.get('status')} · {(i.get('comment') or '')[:70]}"
                for i in items
                if i["id"] == fid
            ),
            fid,
        ),
        key="admin_feedback_selected",
    )
    new_status = st.selectbox("New status", FEEDBACK_STATUSES, key="admin_feedback_status")
    if st.button("Save feedback status", type="primary"):
        try:
            backend.admin_update_feedback(selected, new_status)
        except ApiError as exc:
            st.error(exc.detail)
        else:
            st.success("Feedback updated.")
            st.rerun()


def _reports(backend) -> None:
    try:
        payload = backend.admin_reports()
    except ApiError as exc:
        st.error(exc.detail)
        return
    items = payload.get("items") or []
    if not items:
        empty_state("🚩", "No user reports", "Reports submitted from the Threat Intelligence page will appear here.")
        return
    st.dataframe(
        [
            {
                "Type": item.get("kind"),
                "Status": item.get("status"),
                "Content": item.get("content"),
                "Description": item.get("description"),
                "Created": _format_time(item.get("created_at")),
            }
            for item in items
        ],
        width="stretch",
        hide_index=True,
    )
    selected = st.selectbox(
        "Update report",
        options=[item["id"] for item in items],
        format_func=lambda rid: next(
            (f"{i.get('kind')} · {i.get('status')} · {(i.get('content') or '')[:60]}" for i in items if i["id"] == rid),
            rid,
        ),
        key="admin_report_selected",
    )
    new_status = st.selectbox("New status", REPORT_STATUSES, key="admin_report_status")
    if st.button("Save report status", type="primary"):
        try:
            backend.admin_update_report(selected, new_status)
        except ApiError as exc:
            st.error(exc.detail)
        else:
            st.success("Report updated.")
            st.rerun()


def _scans(backend) -> None:
    level = st.selectbox("Risk level", ["all", "critical", "high", "medium", "low"], key="admin_scan_level")
    try:
        payload = backend.admin_scans(limit=50, level=None if level == "all" else level)
    except ApiError as exc:
        st.error(exc.detail)
        return
    items = payload.get("items") or []
    if not items:
        st.info("No scans for this filter.")
        return
    st.dataframe(
        [
            {
                "Created": _format_time(item.get("created_at")),
                "Type": item.get("kind"),
                "Level": item.get("risk_level"),
                "Score": item.get("risk_score"),
                "Preview": item.get("content_preview"),
                "Indicators": item.get("indicator_count"),
            }
            for item in items
        ],
        width="stretch",
        hide_index=True,
        column_config={"Score": st.column_config.ProgressColumn("Score", min_value=0, max_value=100, format="%d")},
    )


def _logs(backend) -> None:
    try:
        payload = backend.admin_logs()
    except ApiError as exc:
        st.error(exc.detail)
        return
    items = payload.get("items") or []
    if not items:
        st.info("No administrator actions recorded yet.")
        return
    st.dataframe(
        [
            {
                "When": _format_time(item.get("created_at")),
                "Action": item.get("action"),
                "Target": item.get("target"),
                "Details": json.dumps(item.get("details") or {}, ensure_ascii=False)[:160],
            }
            for item in items
        ],
        width="stretch",
        hide_index=True,
    )


def render() -> None:
    require_login()
    if not is_admin():
        st.error("Administrator access required.")
        return
    backend = get_backend()
    page_header(
        "Admin console",
        "Operate the threat database, triage feedback and reports, manage accounts, and review every "
        "privileged action in the audit log.",
        kicker="Administration",
    )
    tabs = st.tabs(["Overview", "Scans", "Users", "Threat database", "Feedback", "Reports", "Audit log"])
    with tabs[0]:
        _overview(backend)
    with tabs[1]:
        _scans(backend)
    with tabs[2]:
        _users(backend)
    with tabs[3]:
        _threats(backend)
    with tabs[4]:
        _feedback(backend)
    with tabs[5]:
        _reports(backend)
    with tabs[6]:
        _logs(backend)
