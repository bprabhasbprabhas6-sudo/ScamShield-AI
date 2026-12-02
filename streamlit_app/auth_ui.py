"""Login and registration UI."""

from __future__ import annotations

import streamlit as st

from .backend import ApiError
from .state import get_backend, is_authenticated, set_auth


def login_form(key: str = "auth") -> None:
    backend = get_backend()
    tab_login, tab_register = st.tabs(["Sign in", "Create account"])

    with tab_login:
        with st.form(f"{key}_login_form", border=False):
            email = st.text_input("Email", key=f"{key}_login_email", placeholder="you@example.com")
            password = st.text_input("Password", type="password", key=f"{key}_login_password")
            submitted = st.form_submit_button("Sign in", type="primary", width="stretch")
        if submitted:
            try:
                payload = backend.login(email.strip(), password)
            except ApiError as exc:
                st.error(exc.detail)
            else:
                set_auth(payload)
                st.rerun()

        st.markdown(
            '<div class="ss-muted" style="margin-top:.6rem">Demo accounts · '
            "<code>demo@scamshield.ai</code> / <code>Demo@12345</code> · "
            "<code>admin@scamshield.ai</code> / <code>Admin@12345</code></div>",
            unsafe_allow_html=True,
        )
        if st.button("One-click demo sign-in", key=f"{key}_demo", width="stretch"):
            try:
                payload = backend.login("demo@scamshield.ai", "Demo@12345")
            except ApiError as exc:
                st.error(exc.detail)
            else:
                set_auth(payload)
                st.rerun()

    with tab_register:
        with st.form(f"{key}_register_form", border=False):
            full_name = st.text_input("Name", key=f"{key}_reg_name", placeholder="Ananya Sharma")
            reg_email = st.text_input("Email", key=f"{key}_reg_email", placeholder="you@example.com")
            reg_password = st.text_input(
                "Password", type="password", key=f"{key}_reg_password", help="At least 8 characters."
            )
            confirm = st.text_input("Confirm password", type="password", key=f"{key}_reg_confirm")
            submitted = st.form_submit_button("Create account", type="primary", width="stretch")
        if submitted:
            if reg_password != confirm:
                st.error("Passwords do not match.")
            else:
                try:
                    payload = backend.register(reg_email.strip(), reg_password, full_name.strip())
                except ApiError as exc:
                    st.error(exc.detail)
                else:
                    set_auth(payload)
                    st.success("Account created.")
                    st.rerun()


def require_login(message: str = "Sign in to use the scanners, save history and export reports.") -> None:
    if is_authenticated():
        return
    st.html(
        f"""
        <div class="ss-hero" style="padding:1.9rem 2rem">
          <span class="ss-pill">🔐 Account required</span>
          <h1 style="font-size:1.5rem;margin:.6rem 0 .4rem">Sign in to ScamShield AI</h1>
          <p style="font-size:.94rem;margin-bottom:0">{message}</p>
        </div>
        """
    )
    st.write("")
    left, right = st.columns([1, 1.15], gap="large")
    with left:
        with st.container(border=True):
            login_form("gate")
    with right:
        st.html(
            """
            <div class="ss-card">
              <span class="ss-card-icon">🧪</span>
              <h4>Why an account?</h4>
              <p>Scans are tied to you so you can revisit reports, bookmark evidence and export PDFs.
              Your submitted content stays in your own history and can be deleted at any time.</p>
            </div>
            """
        )
        st.write("")
        st.html(
            """
            <div class="ss-card">
              <span class="ss-card-icon">🛡️</span>
              <h4>Privacy by design</h4>
              <p>URLs are never opened from the main server unless live inspection is explicitly enabled.
              Detection runs on lexical features, rules and threat-intelligence records.</p>
            </div>
            """
        )
    st.stop()
