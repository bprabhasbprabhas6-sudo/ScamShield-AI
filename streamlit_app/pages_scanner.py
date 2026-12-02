"""URL, SMS and email scanner pages."""

from __future__ import annotations

import streamlit as st

from .auth_ui import require_login
from .backend import ApiError
from .navigation import render_flashes
from .state import get_backend
from .ui import attach_content, empty_state, esc, page_header, result_panel, section

URL_EXAMPLES = {
    "": "— choose an example —",
    "Credential phishing (brand in subdomain)": "http://paypal-secure-verify.top/login",
    "KYC phishing page": "http://sbi-kyc-update.online/verify-account",
    "Legitimate help page": "https://www.amazon.in/gp/help/customer/display.html",
    "Open-source project": "https://github.com/openai/openai-python",
    "Shortened link (destination hidden)": "https://bit.ly/3xYzAbC",
    "Raw IP with login path": "http://203.0.113.10/admin/login",
}

SMS_EXAMPLES = {
    "": "— choose an example —",
    "Bank KYC suspension": (
        "URGENT: Your SBI account will be suspended in 24 hours. Verify your KYC now: "
        "http://sbi-kyc-update.online/verify"
    ),
    "Genuine OTP": (
        "Your OTP for HDFC Bank login is 483920. Do not share this code with anyone. Valid for 10 minutes."
    ),
    "Parcel customs fee": (
        "India Post: Your parcel is held at customs due to unpaid fees of Rs 49. "
        "Pay here within 12 hours or it will be returned: http://indiapost-fee.top/pay"
    ),
    "Fake work-from-home job": (
        "Hi, I am from Amazon HR. You are shortlisted for a work from home job earning Rs.3000 per day. "
        "Pay the refundable registration fee and send your resume on WhatsApp."
    ),
    "Prize / lottery": (
        "Congratulations! Your number won Rs 25,00,000 in the KBC lucky draw. "
        "Send your bank details and processing fee to claim now."
    ),
    "Genuine delivery update": (
        "Your order A123456 from Amazon has been shipped and will arrive on 12 March. Track it in the Amazon app."
    ),
}

EMAIL_EXAMPLES = {
    "": "— choose an example —",
    "Invoice fraud (headers included)": (
        "From: Accounts Receivable <billing@settlement-partners.top>\n"
        "Reply-To: recovery@settlement-partners.top\n"
        "Subject: Invoice INV-88213 overdue - immediate payment required\n"
        "Authentication-Results: spf=fail dkim=fail dmarc=fail\n\n"
        "Hello,\n\nInvoice INV-88213 for Rs.42,500 is overdue. Pay now using the link below "
        "to avoid legal action.\n\nhttp://billing-settlement.top/pay"
    ),
    "Microsoft impersonation": (
        "From: Microsoft Account Team <support@microsoft-account-verify.top>\n"
        "Subject: Unusual sign-in activity - verify within 24 hours\n"
        "Authentication-Results: spf=softfail\n\n"
        "We detected an unusual sign-in to your Microsoft account. Verify your identity "
        "immediately or your account will be locked:\n\n"
        "https://microsoft-account-verify.top/secure/login"
    ),
    "Genuine bank notice": (
        "From: HDFC Bank <alerts@hdfcbank.com>\n"
        "Subject: Your monthly account statement is ready\n"
        "Authentication-Results: spf=pass dkim=pass dmarc=pass\n\n"
        "Dear customer,\n\nYour account statement for February is available in HDFC NetBanking. "
        "Sign in through the official app or website to view it. We will never ask for your OTP, "
        "PIN or password by email."
    ),
}

URL_GUIDANCE = [
    ("🔍", "Read the registered domain", "The real owner is the domain immediately before the first single slash."),
    (
        "🧬",
        "Look-alike detection",
        "Character swaps, punycode and brand names buried in subdomains are scored separately.",
    ),
    ("🌐", "Passive DNS only", "The host is resolved (unless disabled) but the page is not fetched by default."),
]

MESSAGE_GUIDANCE = [
    (
        "🎯",
        "Pattern rules",
        "KYC pressure, OTP harvesting, delivery fees, fake jobs, prizes and threats each raise specific flags.",
    ),
    ("🔗", "Linked URL analysis", "Up to three links inside the message are analysed with the URL engine."),
    ("🖍️", "Phrase highlighting", "The report shows the exact wording that triggered each rule."),
]


def _example_callback(target_key: str):
    def _apply() -> None:
        value = st.session_state.get(f"{target_key}_example", "")
        if value:
            st.session_state[target_key] = value

    return _apply


def _examples(target_key: str, options: dict[str, str], label: str = "Try an example") -> None:
    st.selectbox(
        label,
        options=list(options.keys()),
        format_func=lambda key: options.get(key, key),
        key=f"{target_key}_example",
        on_change=_example_callback(target_key),
    )


def _run(backend, kind: str, content: str, **kwargs) -> bool:
    try:
        with st.spinner("Analysing content against models, rules and intelligence records…"):
            scan = backend.scan(kind, content, **kwargs)
    except ApiError as exc:
        st.error(exc.detail)
        return False
    st.session_state[f"last_scan_{kind}"] = attach_content(scan)
    return True


def _guidance(items: list[tuple[str, str, str]]) -> None:
    for icon, title, body in items:
        st.html(
            f'<div class="ss-card" style="margin-bottom:.7rem;padding:.9rem 1rem">'
            f'<div style="display:flex;gap:.55rem;align-items:flex-start">'
            f'<span style="font-size:1.1rem">{icon}</span>'
            f'<div><h4 style="font-size:.92rem">{esc(title)}</h4>'
            f"<p>{esc(body)}</p></div></div></div>"
        )


def _recent(backend, kind: str, key: str) -> None:
    try:
        history = backend.history(kind=kind, limit=5)
    except ApiError:
        return
    items = history.get("items") or []
    if not items:
        return
    st.write("")
    section("Recent scans of this type", "Reopen a report without re-scanning")
    for item in items:
        cols = st.columns([4, 1.1], gap="small")
        with cols[0]:
            st.html(
                f'<div style="padding:.5rem 0;border-bottom:1px solid #eef2f7">'
                f'<span class="ss-muted">{esc(item["created_at"][:16].replace("T", " "))}</span> · '
                f"<b>{esc(item['risk_level'].title())}</b> {item['risk_score']}/100 · "
                f"{esc(item['content_preview'][:90])}</div>"
            )
        with cols[1]:
            if st.button("Open", key=f"{key}_{item['id']}", width="stretch"):
                try:
                    scan = backend.scan_detail(item["id"])
                except ApiError as exc:
                    st.error(exc.detail)
                else:
                    st.session_state[f"last_scan_{kind}"] = attach_content(scan)
                    st.rerun()


def render_url() -> None:
    require_login()
    render_flashes()
    backend = get_backend()
    page_header(
        "URL scanner",
        "Check a link before you open it. Paste the full URL including http:// or https:// — "
        "the analysis runs without visiting the page.",
        kicker="Link inspection",
    )
    left, right = st.columns([1.65, 1], gap="large")
    with left:
        _examples("url_input", URL_EXAMPLES)
        with st.form("url_scan_form", border=True):
            st.text_input(
                "URL to inspect",
                key="url_input",
                placeholder="https://example.com/login",
                help="Long links are accepted up to 4,096 characters.",
            )
            submitted = st.form_submit_button("Analyse URL", type="primary", width="stretch")
        if submitted:
            value = (st.session_state.get("url_input") or "").strip()
            if len(value) < 4:
                st.warning("Enter a full URL, for example https://example.com/login")
            elif _run(backend, "url", value):
                st.rerun()
    with right:
        st.html('<div class="ss-kicker" style="margin-bottom:.5rem">How this check works</div>')
        _guidance(URL_GUIDANCE)
        st.html(
            '<div class="ss-quote">Live page fetching is disabled by default. Even when enabled by the '
            "operator, private and loopback addresses are blocked and redirects are capped.</div>"
        )

    scan = st.session_state.get("last_scan_url")
    if scan:
        st.write("")
        st.html('<div class="ss-divider"></div>')
        result_panel(scan, backend, key_prefix="url", allow_delete=True)
    else:
        st.write("")
        empty_state(
            "🔗",
            "No URL analysed yet",
            "Paste a suspicious link above. The report will explain every signal and give you concrete next steps.",
        )
    _recent(backend, "url", "url_recent")


def render_message() -> None:
    require_login()
    render_flashes()
    backend = get_backend()
    page_header(
        "Message scanner",
        "Paste an SMS, WhatsApp, Telegram or social-media message. We flag pressure tactics, "
        "credential requests, payment bait and malicious links.",
        kicker="SMS & chat",
    )
    left, right = st.columns([1.65, 1], gap="large")
    with left:
        _examples("sms_input", SMS_EXAMPLES)
        with st.form("sms_scan_form", border=True):
            st.text_area(
                "Message text",
                key="sms_input",
                height=200,
                placeholder="Paste the full message here, including any links…",
            )
            submitted = st.form_submit_button("Analyse message", type="primary", width="stretch")
        if submitted:
            value = (st.session_state.get("sms_input") or "").strip()
            if len(value) < 3:
                st.warning("Paste the message text first.")
            elif _run(backend, "sms", value):
                st.rerun()
    with right:
        st.html('<div class="ss-kicker" style="margin-bottom:.5rem">What we look for</div>')
        _guidance(MESSAGE_GUIDANCE)
        st.html(
            '<div class="ss-quote">Scammers borrow trust and manufacture urgency. Check the sender '
            "through a channel you start yourself, never through the message.</div>"
        )

    scan = st.session_state.get("last_scan_sms")
    if scan:
        st.write("")
        st.html('<div class="ss-divider"></div>')
        result_panel(scan, backend, key_prefix="sms", allow_delete=True)
    else:
        st.write("")
        empty_state(
            "💬",
            "No message analysed yet",
            "Paste a suspicious SMS above. The report highlights the exact phrases that raised a warning.",
        )
    _recent(backend, "sms", "sms_recent")


def render_email() -> None:
    require_login()
    render_flashes()
    backend = get_backend()
    page_header(
        "Email scanner",
        "Paste the email body, or include the header block (From, Reply-To, Authentication-Results) "
        "for sender-spoofing checks in addition to content analysis.",
        kicker="Email",
    )
    left, right = st.columns([1.65, 1], gap="large")
    with left:
        _examples("email_input", EMAIL_EXAMPLES)
        with st.form("email_scan_form", border=True):
            st.text_area(
                "Email content",
                key="email_input",
                height=280,
                placeholder=(
                    "From: Name <sender@example.com>\nSubject: …\n\nEmail body…\n\n"
                    "Tip: include the full header block when you can."
                ),
                help="Headers are optional. When present, sender and authentication checks run automatically.",
            )
            submitted = st.form_submit_button("Analyse email", type="primary", width="stretch")
        if submitted:
            value = (st.session_state.get("email_input") or "").strip()
            if len(value) < 5:
                st.warning("Paste the email content first.")
            elif _run(backend, "email", value):
                st.rerun()
    with right:
        st.html('<div class="ss-kicker" style="margin-bottom:.5rem">Header checks</div>')
        _guidance(
            [
                (
                    "📮",
                    "Sender vs Reply-To",
                    "A reply address on a different domain is a common way to move the conversation to attacker mail.",
                ),
                (
                    "🏷️",
                    "Display-name spoofing",
                    "A friendly name that contains someone else's address, or a brand on an unofficial domain.",
                ),
                (
                    "✅",
                    "SPF / DKIM / DMARC",
                    "Explicit failures in Authentication-Results are reported as verifiable evidence.",
                ),
            ]
        )
        st.html(
            '<div class="ss-quote">The headers below are parsed locally and stored with your scan. '
            "Remove personal information you do not want retained.</div>"
        )

    scan = st.session_state.get("last_scan_email")
    if scan:
        st.write("")
        st.html('<div class="ss-divider"></div>')
        result_panel(scan, backend, key_prefix="email", allow_delete=True)
        headers = (scan.get("details") or {}).get("email_headers") or {}
        if headers:
            st.write("")
            section("Parsed headers", "Values used by the spoofing checks")
            rows = [
                ("From", headers.get("from")),
                ("From domain", headers.get("from_domain")),
                ("Reply-To", headers.get("reply_to")),
                ("Return-Path", headers.get("return_path")),
                ("Authentication failures", ", ".join(headers.get("auth_failures") or [])),
            ]
            st.html(
                "".join(
                    f'<div style="display:flex;justify-content:space-between;gap:1rem;padding:.45rem 0;'
                    f'border-bottom:1px solid #eef2f7;font-size:.85rem">'
                    f'<span style="color:#64748b">{esc(label)}</span>'
                    f'<b style="text-align:right;word-break:break-all">{esc(value or "—")}</b></div>'
                    for label, value in rows
                )
            )
    else:
        st.write("")
        empty_state(
            "✉️",
            "No email analysed yet",
            "Paste a suspicious email above. Include the header block to unlock sender-spoofing checks.",
        )
    _recent(backend, "email", "email_recent")
