"""Account, privacy and system settings."""

from __future__ import annotations

import json
from datetime import datetime

import streamlit as st

from scamshield.config import settings

from .auth_ui import require_login
from .backend import ApiError
from .state import current_user, get_backend, reconnect
from .ui import esc, page_header, section, stat_card

STATUS_LABELS = {
    "url_model": "URL / link model",
    "text_model": "Message & email model",
}


def _format_time(value: str | None) -> str:
    if not value:
        return "—"
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).strftime("%d %b %Y, %H:%M")
    except ValueError:
        return value


def _profile(user: dict) -> None:
    section("Profile", "Account details and session information")
    cols = st.columns(4, gap="medium")
    with cols[0]:
        stat_card("Name", user.get("full_name") or "—", user.get("email", ""), "#1d4ed8")
    with cols[1]:
        stat_card("Role", str(user.get("role", "user")).title(), "Access level", "#0d9488")
    with cols[2]:
        stat_card("Member since", _format_time(user.get("created_at")).split(",")[0], "", "#7c3aed")
    with cols[3]:
        stat_card("Last sign-in", _format_time(user.get("last_login_at")), "", "#d97706")


def _password(backend) -> None:
    section("Password", "Changing your password does not end other active sessions")
    with st.form("change_password_form", border=True):
        cols = st.columns(2)
        with cols[0]:
            current = st.text_input("Current password", type="password", key="pw_current")
        with cols[1]:
            new = st.text_input("New password", type="password", key="pw_new", help="At least 8 characters.")
        confirm = st.text_input("Confirm new password", type="password", key="pw_confirm")
        submitted = st.form_submit_button("Update password", type="primary")
    if submitted:
        if new != confirm:
            st.error("The new passwords do not match.")
        elif len(new) < 8:
            st.error("Use at least 8 characters.")
        else:
            try:
                backend.change_password(current, new)
            except ApiError as exc:
                st.error(exc.detail)
            else:
                st.success("Password updated.")
                for key in ("pw_current", "pw_new", "pw_confirm"):
                    st.session_state.pop(key, None)


def _privacy(backend) -> None:
    section("Data & privacy", "Your scans belong to you")
    left, right = st.columns([1, 1], gap="large")
    with left:
        st.html(
            """
            <div class="ss-card" style="height:100%">
              <span class="ss-card-icon">🗂️</span>
              <h4>What is stored</h4>
              <p>Submitted content, the extracted indicators, the model probability and score breakdown,
              and any feedback you leave. Administrator actions on your data are audit-logged.</p>
              <p style="margin-top:.5rem">Passwords are bcrypt hashes. Access tokens are short-lived JWTs.
              Submitted URLs are not opened by the server unless live inspection is explicitly enabled.</p>
            </div>
            """
        )
    with right:
        try:
            history = backend.history(limit=100).get("items") or []
        except ApiError:
            history = []
        st.download_button(
            "⬇️ Download my scan history (JSON)",
            data=json.dumps(history, indent=2).encode("utf-8"),
            file_name="scamshield-my-scans.json",
            mime="application/json",
            width="stretch",
            disabled=not history,
        )
        st.write("")
        with st.expander("Delete all scan history"):
            st.html('<div class="ss-muted">Permanently deletes every scan and report from your account.</div>')
            confirm = st.checkbox("I understand this cannot be undone", key="settings_confirm_delete")
            if st.button("Delete all my scans", disabled=not confirm):
                try:
                    result = backend.delete_all_scans()
                except ApiError as exc:
                    st.error(exc.detail)
                else:
                    st.success(f"Deleted {result.get('deleted', 0)} scans.")


def _models(backend) -> None:
    section("Detection models", "Running artefacts and held-out evaluation metrics")
    try:
        status = backend.model_status()
    except ApiError as exc:
        st.error(f"Could not read model status: {exc.detail}")
        return
    if status.get("error"):
        st.warning(status["error"])
    for key, label in STATUS_LABELS.items():
        model = status.get(key) or {}
        metrics = model.get("metrics") or {}
        loaded = bool(model.get("loaded"))
        color = "#059669" if loaded else "#dc2626"
        st.html(
            f"""
            <div class="ss-card" style="margin-bottom:.7rem">
              <div style="display:flex;justify-content:space-between;gap:1rem;flex-wrap:wrap;align-items:center">
                <div>
                  <h4 style="margin:0">{esc(label)}</h4>
                  <div class="ss-muted">{esc(model.get("version") or "not loaded")}</div>
                </div>
                <span class="ss-ind-meta" style="color:{color};background:{color}14;
                  padding:.2rem .5rem;border-radius:6px;border:1px solid {color}33">
                  {"LOADED" if loaded else "MISSING"}
                </span>
              </div>
              <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:.6rem;margin-top:.7rem">
                <div><div class="ss-stat-label">Precision</div><b>{float(metrics.get("precision", 0)):.1%}</b></div>
                <div><div class="ss-stat-label">Recall</div><b>{float(metrics.get("recall", 0)):.1%}</b></div>
                <div><div class="ss-stat-label">F1</div><b>{float(metrics.get("f1", 0)):.3f}</b></div>
                <div><div class="ss-stat-label">ROC AUC</div><b>{float(metrics.get("roc_auc", 0)):.3f}</b></div>
              </div>
              <div class="ss-muted" style="margin-top:.55rem">
                {int(metrics.get("test_samples", 0))} held-out samples · threshold
                {float(model.get("threshold") or 0):.2f} · trained on synthetic demonstration data
              </div>
            </div>
            """
        )
    st.html(
        '<div class="ss-muted">Metrics come from a held-out split of a synthetic benchmark. They describe '
        "this benchmark, not real-world accuracy. Replace the datasets with independently labelled samples "
        "before making production claims.</div>"
    )


def _methodology() -> None:
    section("Scoring methodology", "The documented formula behind every risk score")
    st.html(
        """
        <div class="ss-card">
          <p><b>Score = ML probability × 55 + rule evidence (max 30) + intelligence match (max 15)</b></p>
          <p style="margin-top:.5rem">The machine-learning component contributes up to 55 points in proportion
          to the model probability. Deterministic rules contribute severity-weighted points capped at 30.
          A confirmed threat-intelligence match contributes up to 15. The total is clamped to 0–100.</p>
          <p style="margin-top:.5rem">Bands: low &lt; 25, medium 25–49, high 50–74, critical ≥ 75. The model
          threshold and rule weights are versioned with the artefacts.</p>
          <p style="margin-top:.5rem"><b>Explainability:</b> the URL model exposes signed per-feature
          contributions (exact for linear models, importance × deviation for tree ensembles). The text model
          exposes exact token contributions. Rules always display their evidence string.</p>
          <p style="margin-top:.5rem"><b>Limitations:</b> a score is a warning, not proof of fraud. Novel
          campaigns, non-English content and heavily obfuscated pages can be missed. Never treat a low score
          as a guarantee.</p>
        </div>
        """
    )


def _system(backend) -> None:
    section("System & backend", "Connection and safety switches")
    try:
        meta = backend.meta()
    except ApiError as exc:
        st.error(f"Could not read service metadata: {exc.detail}")
        return
    mode = st.session_state.get("backend_mode", "unknown")
    cols = st.columns(4, gap="medium")
    with cols[0]:
        stat_card(
            "Backend",
            "Remote API" if mode == "remote" else "In-process",
            settings.api_url if mode == "remote" else "Same Python process",
            "#1d4ed8" if mode == "remote" else "#d97706",
        )
    with cols[1]:
        stat_card(
            "Live URL fetch", "Enabled" if meta.get("live_url_fetch") else "Disabled", "Safe default: off", "#0d9488"
        )
    with cols[2]:
        stat_card(
            "External intel", "Enabled" if meta.get("external_intel") else "Disabled", "URLhaus / VirusTotal", "#7c3aed"
        )
    with cols[3]:
        stat_card("Version", meta.get("version", "—"), str(meta.get("name", "ScamShield AI")), "#d97706")

    thresholds = meta.get("risk_thresholds") or {}
    st.html(
        f'<div class="ss-muted" style="margin-top:.4rem">Risk bands: low &lt; {thresholds.get("low", 25)} · '
        f"medium {thresholds.get('low', 25)}–{thresholds.get('medium', 50)} · "
        f"high {thresholds.get('medium', 50)}–{thresholds.get('high', 75)} · "
        f"critical ≥ {thresholds.get('high', 75)}</div>"
    )
    if meta.get("default_credentials_warning"):
        st.warning(
            "This deployment is using the development secret key and demo accounts. Set "
            "SCAMSHIELD_SECRET_KEY and change the demo passwords before exposing it."
        )
    if st.button("Re-test backend connection"):
        reconnect()
        st.rerun()


def render() -> None:
    require_login()
    backend = get_backend()
    user = current_user() or {}
    page_header(
        "Settings",
        "Manage your account, review what is stored, and inspect the detection models running behind the scores.",
        kicker="Account",
    )
    _profile(user)
    st.write("")
    left, right = st.columns([1, 1], gap="large")
    with left:
        _password(backend)
    with right:
        _privacy(backend)
    st.write("")
    _models(backend)
    st.write("")
    _methodology()
    st.write("")
    _system(backend)
    st.html(
        '<div class="ss-footer">ScamShield AI · educational fraud-awareness platform. '
        "Not a substitute for professional security advice.</div>"
    )
