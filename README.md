# ScamShield AI

Explainable AI-assisted digital fraud detection and cybersecurity awareness platform, built in Python.
It analyses **URLs, SMS/messages and emails**, combines machine learning with transparent rules and a
local threat database, and shows *why* a score was produced. A score is a **warning, not proof of fraud**.

## What is included

| Area | Implementation |
| --- | --- |
| URL detection | Passive lexical/structural features, brand-impersonation and TLD rules, DNS-only reputation checks, optional hardened live-page fetch |
| Message / SMS detection | TF-IDF text model, urgency/payment/OTP/credential rules, shortened-link and phone/keyword checks |
| Email detection | Same text engine plus header checks: display-name spoofing, domain mismatch, Reply-To/Return-Path mismatch, SPF/DKIM/DMARC failures |
| Explainable AI | Exact token contributions for linear text models; feature-importance × deviation explanations for tree URL models; rule indicators with evidence |
| Threat intelligence | SQLite/PostgreSQL local indicator store, admin CRUD, user browsing, opt-in VirusTotal / URLhaus adapters |
| User workspace | Registration, JWT login, scan history, detail view, bookmarks, feedback, reports, dashboard, notifications, PDF export |
| Awareness hub | Six articles and an eight-question quiz with explanations |
| Admin panel | User management, threat management, feedback/report triage, all-scan view, audit log |
| Security | bcrypt password hashing, JWT bearer auth, RBAC, per-user rate limiting, input sanitisation, security headers, audit records, SSRF-hardened fetcher |
| Delivery | FastAPI + Streamlit, Alembic migrations, Docker Compose, GitHub Actions CI, pytest (88% coverage), Ruff |

## Architecture

```
Streamlit UI (8501)  ──HTTP──▶  FastAPI (8000)  ──SQLAlchemy──▶  PostgreSQL / SQLite
       │                            │
       │                            ├── detection: rules + sklearn/XGBoost models + risk fusion
       │                            ├── intel: local threat DB (+ opt-in external feeds)
       │                            └── services: auth, scans, admin, awareness, PDF reports
       └── fallback: in-process TestClient when the API is offline
```

The UI normally calls the API. If the API cannot be reached, it transparently runs the same endpoints
in-process against the local database, so a single `streamlit run` still works for demos.

## Quick start (local Python)

Python 3.11+ is required. Use `python -m pip`; on some managed Windows machines the bare `pip.exe`
shim is blocked by Application Control.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

Copy-Item .env.example .env          # then edit secrets in .env
python -m scamshield.cli seed --demo # optional: demo users, threat data, articles, sample scans

# API
python -m uvicorn scamshield.api.main:app --reload --host 127.0.0.1 --port 8000

# UI (second terminal)
python -m streamlit run streamlit_app/app.py --server.port 8501
```

Open <http://localhost:8501>. API docs are at <http://localhost:8000/docs>.

### Demo accounts

Created by `seed --demo` (and automatically on first API startup):

| Role | Email | Password |
| --- | --- | --- |
| User | `demo@scamshield.ai` | `Demo@12345` |
| Admin | `admin@scamshield.ai` | `Admin@12345` |

Override with `SCAMSHIELD_DEMO_PASSWORD`, `SCAMSHIELD_ADMIN_PASSWORD` and `SCAMSHIELD_ADMIN_EMAILS`.
Never use these credentials in production, and set a real `SCAMSHIELD_SECRET_KEY`.

## Docker Compose

```powershell
docker compose up --build
```

This starts PostgreSQL, runs the Alembic migration once, then starts the API on port 8000 and the
Streamlit UI on port 8501. Override `POSTGRES_PASSWORD` and `SCAMSHIELD_SECRET_KEY` in a `.env` file
before using it anywhere but localhost. Demo users are only auto-created in development; in a
production Compose stack, register an account using an email listed in `SCAMSHIELD_ADMIN_EMAILS` to
obtain the first admin user.

## Example API calls

```powershell
# Login
$token = (Invoke-RestMethod http://localhost:8000/api/v1/auth/login -Method Post `
  -ContentType application/json -Body '{"email":"demo@scamshield.ai","password":"Demo@12345"}').access_token
$headers = @{ Authorization = "Bearer $token" }

# URL scan
Invoke-RestMethod http://localhost:8000/api/v1/scan/url -Method Post -Headers $headers `
  -ContentType application/json -Body '{"url":"http://paypal-secure-verify.top/login"}'

# SMS scan
Invoke-RestMethod http://localhost:8000/api/v1/scan/message -Method Post -Headers $headers `
  -ContentType application/json -Body '{"content":"URGENT: your bank account will be blocked. Verify OTP at http://bit.ly/abc"}'

# Generic scan (any kind)
Invoke-RestMethod http://localhost:8000/api/v1/scan -Method Post -Headers $headers `
  -ContentType application/json -Body '{"kind":"email","content":"From: ...","subject":"..."}'

# History and PDF report
Invoke-RestMethod http://localhost:8000/api/v1/scans/history -Headers $headers
Invoke-WebRequest http://localhost:8000/api/v1/scans/<scan-id>/report.pdf -Headers $headers -OutFile report.pdf
```

All authenticated endpoints are documented interactively at `/docs`.

## How the risk score is calculated

`risk_score = ml_component + rule_component + intel_component`, clamped to `0..100`:

| Component | Formula | Max |
| --- | --- | --- |
| `ml_component` | model probability × 55 | 55 |
| `rule_component` | `30 × (1 − exp(−Σ indicator points / 22))` | 30 |
| `intel_component` | 15 if a known-threat indicator matches | 15 |

Diminishing returns on rules prevent many low-severity signals from dominating. A critical indicator
forces a floor of 60; a known-threat match forces a floor of 70. Bands:

| Score | Level | Label |
| --- | --- | --- |
| 0–19 | `low` | `legitimate` |
| 20–44 | `medium` | `suspicious` |
| 45–69 | `high` | `suspicious` |
| 70–100 | `critical` | `malicious` |

Every result includes `breakdown`, `indicators` with evidence, a plain-language `explanation` and
recommended actions. The formula and thresholds live in `scamshield/detection/risk.py` and are exposed
by `GET /api/v1/meta`.

## Model training and metrics provenance

Models are trained by:

```powershell
python -m scamshield.cli train
```

This uses `data/urls.csv` and `data/messages.csv` (generating them first if absent), evaluates several
candidates on a held-out split, selects by F2, and writes `artifacts/url_model.joblib`,
`artifacts/text_model.joblib` and `artifacts/metrics.json`. Current shipped holdout results:

| Model | Selected | Precision | Recall | F1 | Holdout size |
| --- | --- | --- | --- | --- | --- |
| URL | Random forest (threshold 0.40) | 0.983 | 0.979 | 0.981 | 1,650 of 6,600 |
| Text (SMS/email) | TF-IDF + logistic regression (threshold 0.10) | 0.986 | 0.984 | 0.985 | 1,000 of 5,000 |

**These are demonstration figures on seeded synthetic templates, not independent benchmark results.**
They meet the PRD's 90% precision/recall target on that synthetic holdout only. Replace the generated
data with independently labelled production data before making operational claims. `transformers` is
intentionally not required; SHAP is used in training-time analysis while runtime explanations are
computed deterministically from the shipped pipelines.

## Security notes

- Passwords: SHA-256 pre-hash + bcrypt (cost 12). Tokens: HS256 JWT with expiry. Roles: `user` / `admin`.
- Rate limiting on authentication and scans; request IDs, security headers and generic 500 responses.
- All free text is sanitised and length-limited; report content is never rendered as HTML in the UI.
- **URL fetching is disabled by default.** Normal scans use passive features and DNS resolution only.
- If `SCAMSHIELD_ALLOW_LIVE_FETCH=true`, `scamshield/intel/safe_fetch.py` allows only HTTP(S), resolves
  the host first, rejects private/loopback/link-local/cloud-metadata ranges, pins the TCP connection to
  the validated IP while preserving TLS SNI and certificate checks, follows redirects manually with
  re-validation, and caps redirects, timeout, bytes and content type. In production this should run in
  an isolated worker with egress filtering, not in the API process.
- External threat feeds are opt-in (`SCAMSHIELD_EXTERNAL_INTEL`, `SCAMSHIELD_URLHAUS`) and fail closed.

## Database and migrations

The API calls `Base.metadata.create_all()` on startup so a fresh local install works immediately.
For managed deployments use Alembic:

```powershell
python -m scamshield.cli db upgrade          # apply migrations to an empty database
python -m scamshield.cli db stamp head       # only if create_all already made the tables
python -m scamshield.cli db revision "change description"
python -m scamshield.cli db current
```

`DATABASE_URL` selects the backend: SQLite by default, or e.g.
`postgresql+psycopg://user:pass@host:5432/scamshield` (install the `postgres` extra).

## Quality checks

```powershell
python -m ruff check .
python -m ruff format --check .
python -m pytest --cov=scamshield --cov-report=term-missing
```

Latest local run: **109 tests passed, 88% coverage** (gate: 80%). CI runs lint, format check and the
coverage-gated test suite on Python 3.11 and 3.13.

## Project structure

```
scamshield/
  api/            FastAPI app, dependencies, routers
  detection/      features, rules, models, trainer, explainability, risk fusion, datasets
  intel/          SSRF-hardened fetcher and threat-intelligence adapters
  reports/        PDF report generation
  services/       auth, scan, admin and awareness business logic
  config.py       environment-driven settings
  db.py models.py schemas.py security.py cli.py bootstrap.py
streamlit_app/    multi-page responsive UI
tests/            unit and API tests
migrations/       Alembic environment and initial schema
artifacts/        trained models and metrics
data/             seeded synthetic training datasets
```

## Limitations

- No model can prove fraud. Treat every result as triage support and verify independently.
- Synthetic training data limits real-world generalisation; retrain on representative labelled data.
- URL inspection cannot see login-page content unless live fetch is explicitly enabled, and even then
  it cannot guarantee that a page is authentic.
- External intelligence is optional and may be incomplete or stale.
- This is a demonstration platform; a production deployment needs secrets management, monitoring,
  isolated fetch workers, backups and a formal security review.

MIT licensed.
