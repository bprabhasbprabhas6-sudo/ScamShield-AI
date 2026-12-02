# ScamShield AI - API and Streamlit UI image.
FROM python:3.13-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir "psycopg[binary]>=3.2,<4"

COPY alembic.ini ./
COPY migrations ./migrations
COPY pyproject.toml ./
COPY scamshield ./scamshield
COPY streamlit_app ./streamlit_app
COPY artifacts ./artifacts
COPY data ./data

RUN useradd --create-home --uid 10001 appuser \
    && chown -R appuser:appuser /app
USER appuser

ENV SCAMSHIELD_API_HOST=0.0.0.0 \
    SCAMSHIELD_API_URL=http://api:8000 \
    SCAMSHIELD_ENV=production

EXPOSE 8000 8501

# Override the command in docker-compose to start the UI.
CMD ["uvicorn", "scamshield.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
