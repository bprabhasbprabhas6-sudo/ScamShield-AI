"""Visual theme: colours, CSS and small HTML primitives."""

from __future__ import annotations

import streamlit as st

PRIMARY = "#1d4ed8"
PRIMARY_DARK = "#1e3a8a"
ACCENT = "#0d9488"

LEVEL_COLORS: dict[str, str] = {
    "low": "#059669",
    "medium": "#d97706",
    "high": "#ea580c",
    "critical": "#dc2626",
    "unknown": "#64748b",
}

LEVEL_BG: dict[str, str] = {
    "low": "#ecfdf5",
    "medium": "#fffbeb",
    "high": "#fff7ed",
    "critical": "#fef2f2",
    "unknown": "#f8fafc",
}

LEVEL_LABEL: dict[str, str] = {
    "low": "Low risk",
    "medium": "Medium risk",
    "high": "High risk",
    "critical": "Critical risk",
    "unknown": "Unknown",
}

SEVERITY_COLORS: dict[str, str] = {
    "info": "#64748b",
    "low": "#059669",
    "medium": "#d97706",
    "high": "#ea580c",
    "critical": "#dc2626",
}

CATEGORY_LABELS: dict[str, str] = {
    "url_structure": "URL structure",
    "url_reputation": "Domain reputation",
    "impersonation": "Impersonation",
    "credential_theft": "Credential theft",
    "payment_fraud": "Payment fraud",
    "reward_scam": "Prize / reward scam",
    "job_scam": "Job scam",
    "investment_scam": "Investment scam",
    "social_engineering": "Social engineering",
    "suspicious_link": "Suspicious link",
    "obfuscation": "Obfuscation",
    "transport": "Transport security",
    "malware": "Malware delivery",
    "urgency": "Urgency pressure",
    "threat": "Threats",
    "callback_fraud": "Callback fraud",
    "refund_scam": "Refund scam",
    "threat_intelligence": "Threat intelligence",
    "infrastructure": "Infrastructure",
    "other": "Other",
}

CSS = """
<style>
:root {
  --ss-primary: #1d4ed8;
  --ss-ink: #0f172a;
  --ss-muted: #64748b;
  --ss-border: #e2e8f0;
  --ss-card: #ffffff;
  --ss-bg: #f6f8fc;
}
.stApp { background: var(--ss-bg); }
html, body, [class*="css"] { font-family: "Segoe UI", system-ui, -apple-system, sans-serif; }
.block-container { padding-top: 2.1rem; padding-bottom: 3rem; max-width: 1180px; }

/* Sidebar */
section[data-testid="stSidebar"] {
  background: #ffffff;
  border-right: 1px solid var(--ss-border);
}
section[data-testid="stSidebar"] .block-container { padding-top: 1.2rem; }
.ss-brand { display:flex; align-items:center; gap:.6rem; padding:.2rem 0 1rem 0; }
.ss-brand-mark {
  width:38px; height:38px; border-radius:11px; display:flex; align-items:center; justify-content:center;
  background: linear-gradient(135deg, #1d4ed8, #0d9488); color:#fff; font-size:19px;
  box-shadow: 0 6px 16px rgba(29,78,216,.28);
}
.ss-brand-name { font-weight: 750; font-size: 1.02rem; color: var(--ss-ink); line-height:1.1; }
.ss-brand-sub { font-size: .68rem; color: var(--ss-muted); letter-spacing:.04em; text-transform:uppercase; }

/* Hero */
.ss-hero {
  background: radial-gradient(1100px 400px at 8% -30%, rgba(13,148,136,.45), transparent 60%),
              linear-gradient(115deg, #0b1f4b 0%, #17327a 55%, #1d4ed8 100%);
  border-radius: 20px; padding: 2.4rem 2.5rem; color: #fff; position: relative; overflow: hidden;
  box-shadow: 0 18px 40px rgba(15,23,42,.18);
}
.ss-hero::after {
  content:""; position:absolute; right:-70px; top:-70px; width:300px; height:300px; border-radius:50%;
  background: radial-gradient(circle, rgba(255,255,255,.14), transparent 65%);
}
.ss-hero h1 { font-size: 2.15rem; line-height:1.15; margin:.55rem 0 .7rem 0; font-weight: 780; letter-spacing:-.02em; color:#fff;}
.ss-hero p { color: #dbeafe; font-size: 1.02rem; max-width: 640px; margin: 0 0 1.1rem 0; }
.ss-pill {
  display:inline-flex; align-items:center; gap:.4rem; padding:.32rem .7rem; border-radius:999px;
  background: rgba(255,255,255,.14); border:1px solid rgba(255,255,255,.22); color:#e0f2fe;
  font-size:.74rem; font-weight:600; letter-spacing:.03em; text-transform:uppercase;
}
.ss-hero-actions { display:flex; gap:.6rem; flex-wrap:wrap; margin-top:.2rem; }
.ss-chip {
  display:inline-block; padding:.28rem .6rem; border-radius:7px; font-size:.72rem; font-weight:650;
  background:rgba(255,255,255,.12); border:1px solid rgba(255,255,255,.18); color:#e2e8f0;
}

/* Cards */
.ss-card {
  background: var(--ss-card); border:1px solid var(--ss-border); border-radius:16px;
  padding:1.15rem 1.25rem; box-shadow: 0 1px 2px rgba(15,23,42,.04);
}
.ss-card h4 { margin:0 0 .35rem 0; font-size:1rem; color:var(--ss-ink); }
.ss-card p { margin:0; color:var(--ss-muted); font-size:.88rem; line-height:1.5; }
.ss-card-icon { font-size:1.35rem; margin-bottom:.45rem; display:block; }

.ss-kicker { font-size:.72rem; font-weight:700; letter-spacing:.09em; text-transform:uppercase; color:var(--ss-muted); }
.ss-section-title { font-size:1.14rem; font-weight:720; color:var(--ss-ink); margin:.2rem 0 .1rem 0; }
.ss-section-sub { color:var(--ss-muted); font-size:.88rem; margin-bottom:.6rem; }

/* Risk badge */
.ss-badge {
  display:inline-flex; align-items:center; gap:.45rem; padding:.3rem .7rem; border-radius:999px;
  font-size:.78rem; font-weight:720; letter-spacing:.02em;
}
.ss-badge .dot { width:8px; height:8px; border-radius:50%; }
.ss-score {
  font-size:2.1rem; font-weight:800; line-height:1; letter-spacing:-.03em;
}

/* Indicator rows */
.ss-ind {
  border:1px solid var(--ss-border); border-left:4px solid var(--ss-border);
  border-radius:12px; padding:.8rem .95rem; background:#fff; margin-bottom:.55rem;
}
.ss-ind-title { font-weight:680; font-size:.94rem; color:var(--ss-ink); margin:0; }
.ss-ind-meta { font-size:.71rem; font-weight:700; letter-spacing:.05em; text-transform:uppercase; }
.ss-ind-body { color:#475569; font-size:.855rem; line-height:1.5; margin:.35rem 0 0 0; }
.ss-evidence {
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size:.76rem; color:#334155;
  background:#f1f5f9; border-radius:6px; padding:.28rem .5rem; display:inline-block; margin-top:.4rem;
  word-break: break-all;
}

/* Message highlight */
.ss-message {
  background:#fff; border:1px solid var(--ss-border); border-radius:12px; padding:1rem 1.1rem;
  font-size:.92rem; line-height:1.7; color:#1e293b; white-space:pre-wrap;
}
mark.ss-hl { padding:.05rem .18rem; border-radius:4px; font-weight:600; }

/* Misc */
.ss-divider { height:1px; background:var(--ss-border); margin:1.1rem 0; }
.ss-muted { color:var(--ss-muted); font-size:.82rem; }
.ss-stat { font-size:1.65rem; font-weight:760; color:var(--ss-ink); letter-spacing:-.02em; line-height:1.1; }
.ss-stat-label { font-size:.74rem; color:var(--ss-muted); font-weight:600; letter-spacing:.03em; text-transform:uppercase; }
.ss-footer { color:var(--ss-muted); font-size:.76rem; text-align:center; padding-top:1.4rem; }
.ss-quote {
  border-left:3px solid var(--ss-primary); background:#eff6ff; border-radius:0 10px 10px 0;
  padding:.75rem 1rem; color:#1e3a8a; font-size:.88rem;
}
div[data-testid="stMetric"] {
  background:#fff; border:1px solid var(--ss-border); border-radius:14px; padding:.75rem .9rem;
}
div[data-testid="stMetricLabel"] p { font-size:.78rem !important; color:var(--ss-muted) !important; }
div[data-testid="stMetricValue"] { font-size:1.5rem !important; }
.stButton > button, .stDownloadButton > button { border-radius:10px; font-weight:600; }
.stButton > button[kind="primary"] { background:var(--ss-primary); border-color:var(--ss-primary); }
.stTabs [data-baseweb="tab-list"] { gap: .3rem; }
.stTabs [data-baseweb="tab"] { border-radius: 9px 9px 0 0; padding:.5rem 1rem; font-weight:600; }
#MainMenu, footer { visibility: hidden; }
</style>
"""


def inject() -> None:
    st.html(CSS)


def brand_header() -> str:
    return """
    <div class="ss-brand">
      <div class="ss-brand-mark">🛡️</div>
      <div>
        <div class="ss-brand-name">ScamShield AI</div>
        <div class="ss-brand-sub">Fraud detection</div>
      </div>
    </div>
    """


def level_color(level: str) -> str:
    return LEVEL_COLORS.get(level, LEVEL_COLORS["unknown"])


def level_bg(level: str) -> str:
    return LEVEL_BG.get(level, LEVEL_BG["unknown"])


def level_label(level: str) -> str:
    return LEVEL_LABEL.get(level, "Unknown")


def category_label(category: str) -> str:
    return CATEGORY_LABELS.get(category, category.replace("_", " ").title())
