"""ScamShield AI — Streamlit application entry point.

Run from the project root:

    streamlit run streamlit_app/app.py

The UI talks to the FastAPI service when it is reachable and otherwise runs the
same API in-process, so a single command is enough for a demo.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import streamlit as st  # noqa: E402

from scamshield.config import settings  # noqa: E402
from streamlit_app import (  # noqa: E402  # noqa: E402
    pages_admin,
    pages_auth,
    pages_awareness,
    pages_dashboard,
    pages_history,
    pages_intel,
    pages_landing,
    pages_scanner,
    pages_settings,
)
from streamlit_app.backend import ApiError  # noqa: E402
from streamlit_app.navigation import goto  # noqa: E402
from streamlit_app.state import current_user, get_backend, is_admin, is_authenticated, logout  # noqa: E402
from streamlit_app.theme import brand_header, inject  # noqa: E402
from streamlit_app.ui import esc  # noqa: E402

st.set_page_config(
    page_title="ScamShield AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
    menu_items={
        "About": "ScamShield AI — explainable digital fraud detection and cybersecurity awareness.",
    },
)

inject()


def _sidebar_identity() -> None:
    st.sidebar.html(brand_header())
    user = current_user()
    if not user:
        st.sidebar.html(
            '<div class="ss-muted" style="padding:.2rem .1rem .8rem">Sign in to scan content, keep history '
            "and export reports.</div>"
        )
        if st.sidebar.button("Sign in", type="primary", width="stretch", key="sidebar_signin"):
            goto("Sign in")
        return

    initial = (user.get("full_name") or user.get("email") or "?").strip()[:1].upper()
    role = str(user.get("role", "user")).title()
    st.sidebar.html(
        f"""
        <div style="display:flex;gap:.6rem;align-items:center;padding:.2rem .1rem .7rem">
          <div style="width:34px;height:34px;border-radius:10px;background:#e8efff;color:#1d4ed8;
            display:flex;align-items:center;justify-content:center;font-weight:800">{esc(initial)}</div>
          <div style="min-width:0">
            <div style="font-weight:650;font-size:.84rem;color:#0f172a;overflow:hidden;text-overflow:ellipsis">
              {esc(user.get("full_name") or user.get("email"))}
            </div>
            <div class="ss-muted" style="font-size:.7rem">{esc(role)}</div>
          </div>
        </div>
        """
    )
    col_a, col_b = st.sidebar.columns(2)
    with col_a:
        if st.button("Sign out", width="stretch", key="sidebar_signout"):
            logout()
            goto("Landing")
    with col_b:
        if st.button("Settings", width="stretch", key="sidebar_settings"):
            goto("Settings")


def _sidebar_footer() -> None:
    mode = st.session_state.get("backend_mode")
    if mode == "remote":
        badge, color = "Live API", "#059669"
    elif mode == "local":
        badge, color = "In-process engine", "#d97706"
    else:
        badge, color = "Ready", "#64748b"
    st.sidebar.html(
        f"""
        <div style="margin-top:1rem;padding-top:.8rem;border-top:1px solid #e2e8f0">
          <div class="ss-muted" style="display:flex;justify-content:space-between;align-items:center">
            <span>v{esc(settings.version)}</span>
            <span style="color:{color};font-weight:650">● {esc(badge)}</span>
          </div>
          <div class="ss-muted" style="font-size:.68rem;margin-top:.35rem;line-height:1.4">
            Scores are warnings, not proof of fraud.
          </div>
        </div>
        """
    )
    if mode == "local":
        st.sidebar.caption("Start the API with `uvicorn scamshield.api.main:app` to use the remote service.")


def _validate_session() -> None:
    if not is_authenticated():
        return
    backend = get_backend()
    try:
        user = backend.me()
    except ApiError as exc:
        if exc.status in (401, 403):
            logout()
            st.session_state.setdefault("_flash_messages", []).append(
                ("warning", "Your session expired. Please sign in again.")
            )
            st.rerun()
    except Exception:
        # Network hiccups should not destroy the session; individual pages show errors.
        pass
    else:
        st.session_state["user"] = user


_sidebar_identity()

landing = st.Page(pages_landing.render, title="Landing", icon="🏠", default=True, url_path="home")
dashboard = st.Page(pages_dashboard.render, title="Dashboard", icon="📊", url_path="dashboard")
url_scanner = st.Page(pages_scanner.render_url, title="URL Scanner", icon="🔗", url_path="url-scanner")
message_scanner = st.Page(pages_scanner.render_message, title="Message Scanner", icon="💬", url_path="message-scanner")
email_scanner = st.Page(pages_scanner.render_email, title="Email Scanner", icon="✉️", url_path="email-scanner")
history = st.Page(pages_history.render, title="History & Reports", icon="🗂️", url_path="history")
intel = st.Page(pages_intel.render, title="Threat Intel", icon="🛰️", url_path="threat-intel")
awareness = st.Page(pages_awareness.render, title="Awareness Hub", icon="🎓", url_path="awareness")
settings_page = st.Page(pages_settings.render, title="Settings", icon="⚙️", url_path="settings")
admin_page = st.Page(pages_admin.render, title="Admin", icon="🛠️", url_path="admin")
signin = st.Page(pages_auth.render, title="Sign in", icon="🔐", url_path="sign-in")

all_pages = {
    page.title: page
    for page in (
        landing,
        dashboard,
        url_scanner,
        message_scanner,
        email_scanner,
        history,
        intel,
        awareness,
        settings_page,
        admin_page,
        signin,
    )
}

authenticated = is_authenticated()
navigation: dict[str, list[st.Page]] = {"Explore": [landing]}
if authenticated:
    navigation["Workspace"] = [dashboard, url_scanner, message_scanner, email_scanner, history]
    navigation["Intelligence"] = [intel]
navigation["Learn"] = [awareness]
if authenticated:
    navigation["Account"] = [settings_page]
    if is_admin():
        navigation["Account"].append(admin_page)
else:
    navigation["Access"] = [signin]

nav = st.navigation(navigation, position="sidebar", expanded=authenticated)
_sidebar_footer()

requested = st.session_state.pop("_goto_page", None)
if requested and requested in all_pages:
    st.switch_page(all_pages[requested])

_validate_session()
nav.run()
