"""Public landing page."""

from __future__ import annotations

import streamlit as st

from .navigation import goto
from .state import current_user, get_backend, is_authenticated
from .ui import esc

FEATURES = [
    (
        "🔗",
        "URL & domain analysis",
        "Lexical and hostname features catch look-alike domains, punycode, raw IPs, "
        "URL shorteners and brand impersonation — without opening the link.",
    ),
    (
        "💬",
        "SMS & message scanning",
        "Detects KYC fraud, delivery-fee bait, fake job offers, OTP harvesting and "
        "threats, with the exact phrases that triggered each flag highlighted.",
    ),
    (
        "✉️",
        "Email header checks",
        "Sender/Reply-To mismatches, display-name spoofing and failed SPF, DKIM or "
        "DMARC results are surfaced as separate, verifiable evidence.",
    ),
    (
        "🧠",
        "Explainable scoring",
        "Every score breaks down into machine-learning probability, rule evidence and "
        "threat-intelligence matches. Nothing is a black box.",
    ),
    (
        "🛰️",
        "Threat intelligence",
        "Curated indicators are matched locally. Optional URLhaus and VirusTotal "
        "lookups are off by default and never fetch arbitrary pages.",
    ),
    (
        "🎓",
        "Awareness hub",
        "Short, practical guides plus a quiz so you learn the patterns behind the "
        "warnings instead of just reacting to them.",
    ),
]

STEPS = [
    ("1", "Paste or forward", "Drop in a URL, an SMS, or an email with its header block."),
    ("2", "We analyse safely", "Models, deterministic rules and intelligence records run in one pass."),
    ("3", "Act with evidence", "Read the flagged phrases, follow the safety actions and export a PDF."),
]


def _hero(authenticated: bool) -> None:
    st.html(
        """
        <div class="ss-hero">
          <span class="ss-pill">🛡️ AI-powered fraud detection</span>
          <h1>Check it before you click, pay or reply.</h1>
          <p>ScamShield AI inspects suspicious links, messages and emails, explains exactly
          what raised a warning, and tells you what to do next. Built for everyday users,
          students, and the people who support them.</p>
          <div class="ss-hero-actions">
            <span class="ss-chip">✓ Explainable risk scores</span>
            <span class="ss-chip">✓ SSRF-safe URL handling</span>
            <span class="ss-chip">✓ Private scan history</span>
            <span class="ss-chip">✓ Mobile friendly</span>
          </div>
        </div>
        """
    )
    st.write("")
    col_a, col_b, col_c, _ = st.columns([1.1, 1.1, 1.1, 1.4])
    with col_a:
        if st.button("Start a scan", type="primary", width="stretch"):
            goto("URL Scanner" if authenticated else "Sign in")
    with col_b:
        if st.button("Explore the awareness hub", width="stretch"):
            goto("Awareness Hub")
    with col_c:
        if st.button("See how scoring works", width="stretch"):
            goto("Dashboard" if authenticated else "Sign in")


def _feature_grid() -> None:
    st.write("")
    st.html('<div class="ss-kicker">Capabilities</div>')
    st.html('<div class="ss-section-title">Six checks. One clear verdict.</div>')
    st.html(
        '<div class="ss-section-sub">Each module contributes independent evidence, so a single '
        "false signal cannot decide the result on its own.</div>"
    )
    rows = [FEATURES[:3], FEATURES[3:]]
    for row in rows:
        cols = st.columns(3, gap="medium")
        for col, (icon, title, body) in zip(cols, row, strict=False):
            with col:
                st.html(
                    f'<div class="ss-card" style="height:100%">'
                    f'<span class="ss-card-icon">{icon}</span>'
                    f"<h4>{esc(title)}</h4><p>{esc(body)}</p></div>"
                )
        st.write("")


def _how_it_works() -> None:
    st.html('<div class="ss-kicker" style="margin-top:.6rem">How it works</div>')
    st.html('<div class="ss-section-title">Evidence in, explanation out</div>')
    cols = st.columns(3, gap="medium")
    for col, (number, title, body) in zip(cols, STEPS, strict=False):
        with col:
            st.html(
                f"""
                <div class="ss-card" style="height:100%">
                  <div style="display:flex;align-items:center;gap:.55rem;margin-bottom:.35rem">
                    <span style="width:26px;height:26px;border-radius:8px;background:#e8efff;color:#1d4ed8;
                      display:inline-flex;align-items:center;justify-content:center;font-weight:800;font-size:.82rem">
                      {number}
                    </span>
                    <h4 style="margin:0">{esc(title)}</h4>
                  </div>
                  <p>{esc(body)}</p>
                </div>
                """
            )


def _trust_section() -> None:
    st.write("")
    left, right = st.columns([1.15, 1], gap="large")
    with left:
        st.html(
            """
            <div class="ss-card" style="height:100%">
              <span class="ss-card-icon">🔐</span>
              <h4>Privacy and safety by default</h4>
              <p>ScamShield never opens a submitted URL from the main server unless live
              inspection is explicitly enabled by the operator. Private, loopback and
              link-local addresses are blocked, redirects are capped, and DNS is the only
              passive network call made.</p>
              <p style="margin-top:.6rem">Passwords are hashed with bcrypt, sessions use
              short-lived JWTs, and every administrator action is audit-logged. Your scan
              history belongs to you and can be deleted at any time.</p>
            </div>
            """
        )
    with right:
        st.html(
            """
            <div class="ss-card" style="height:100%">
              <span class="ss-card-icon">⚖️</span>
              <h4>A warning, not proof of fraud</h4>
              <p>Risk scores combine a trained classifier, transparent rules and
              threat-intelligence records. A high score means "treat this carefully and
              verify independently" — not "this is definitely a crime".</p>
              <p style="margin-top:.6rem">The scoring formula, thresholds and every rule
              are documented, and the report shows which features pushed the score up or
              down so you can judge the evidence yourself.</p>
            </div>
            """
        )


def _cta() -> None:
    st.write("")
    st.html(
        """
        <div class="ss-hero" style="padding:1.8rem 2rem">
          <span class="ss-pill">Ready when you are</span>
          <h1 style="font-size:1.55rem;margin:.55rem 0 .4rem">One scan takes seconds. A bad click can take months to fix.</h1>
          <p style="margin-bottom:0">Create a free account to keep your reports, bookmark evidence and export PDFs.</p>
        </div>
        """
    )
    col_a, col_b, _ = st.columns([1, 1, 2])
    with col_a:
        st.write("")
        if st.button("Create a free account", type="primary", width="stretch"):
            goto("Sign in")
    with col_b:
        st.write("")
        if st.button("Take the 2-minute quiz", width="stretch"):
            goto("Awareness Hub")


def render() -> None:
    user = current_user()
    if is_authenticated() and user:
        st.html(
            f'<div class="ss-muted" style="margin-bottom:.6rem">Signed in as '
            f"<b>{esc(user.get('full_name') or user.get('email'))}</b> · {esc(user.get('role', 'user'))}</div>"
        )
    _hero(is_authenticated())
    _feature_grid()
    _how_it_works()
    _trust_section()
    if not is_authenticated():
        _cta()
    else:
        get_backend()  # keep the cached backend warm for navigation
