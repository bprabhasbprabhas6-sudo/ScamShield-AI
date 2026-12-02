"""Sign-in page."""

from __future__ import annotations

import streamlit as st

from .auth_ui import login_form
from .navigation import goto
from .state import current_user, is_authenticated
from .ui import esc


def render() -> None:
    if is_authenticated():
        user = current_user() or {}
        st.html(
            f"""
            <div class="ss-card" style="max-width:560px;margin:2rem auto;text-align:center">
              <span class="ss-card-icon">✅</span>
              <h4>You are already signed in</h4>
              <p>{esc(user.get("email"))} · {esc(user.get("role", "user"))}</p>
            </div>
            """
        )
        if st.button("Open dashboard", type="primary"):
            goto("Dashboard")
        return

    st.html(
        """
        <div class="ss-hero" style="padding:1.8rem 2rem">
          <span class="ss-pill">🔐 Secure access</span>
          <h1 style="font-size:1.6rem;margin:.55rem 0 .35rem">Sign in to ScamShield AI</h1>
          <p style="font-size:.94rem;margin-bottom:0">Use your account to scan content, keep a private
          history, bookmark reports and export PDFs. New here? Create an account in the second tab.</p>
        </div>
        """
    )
    st.write("")
    left, right = st.columns([1, 1], gap="large")
    with left:
        with st.container(border=True):
            login_form("signin")
    with right:
        st.html(
            """
            <div class="ss-card" style="margin-bottom:.8rem">
              <span class="ss-card-icon">🧪</span>
              <h4>Demo workspace</h4>
              <p><code>demo@scamshield.ai</code> / <code>Demo@12345</code><br>
              <code>admin@scamshield.ai</code> / <code>Admin@12345</code></p>
              <p style="margin-top:.5rem">Demo accounts are created only in development mode with seeded data.</p>
            </div>
            """
        )
        st.html(
            """
            <div class="ss-card">
              <span class="ss-card-icon">🔑</span>
              <h4>Password guidance</h4>
              <p>Use at least 8 characters. Passwords are stored as bcrypt hashes, never in plain text.
              Sessions expire automatically, and you can change your password from Settings.</p>
            </div>
            """
        )
    st.html(
        '<div class="ss-footer">ScamShield AI is an educational detection tool. '
        "If you are in immediate danger or have lost money, contact your bank and local authorities.</div>"
    )
