# SENTINEL-X single-service image: FastAPI serves the API, the Defense Center at /
# and REDLAB at /attack/. See docs/DEPLOY.md for the environment variables.

# --- Stage 1: build both frontends ---
FROM node:22-slim AS frontend
WORKDIR /src

COPY defense-center/package.json defense-center/package-lock.json defense-center/
RUN npm ci --prefix defense-center --no-audit --no-fund

COPY redlab/package.json redlab/package-lock.json redlab/
RUN npm ci --prefix redlab --no-audit --no-fund

COPY defense-center/ defense-center/
RUN npm run build --prefix defense-center

COPY redlab/ redlab/
# Non-root base: outputs redlab/dist-attack with /attack/ asset URLs and router basename.
RUN REDLAB_BASE_PATH=/attack/ npm run build --prefix redlab


# --- Stage 2: Python runtime ---
FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY backend/requirements.txt backend/requirements.txt
RUN pip install -r backend/requirements.txt

# Runtime files the backend reads (paths are resolved relative to backend/app):
#   backend/app/**            code + app/data/*.json (ATT&CK subset, threat indicators)
#   legal/*.md                terms/privacy served by /api/legal and terms version for runs
#   defense-center/dist       Defense Center SPA mounted at /
#   redlab/dist-attack        REDLAB SPA mounted at /attack/
COPY backend/app backend/app
COPY legal legal
COPY --from=frontend /src/defense-center/dist defense-center/dist
COPY --from=frontend /src/redlab/dist-attack redlab/dist-attack

RUN useradd --create-home --uid 10001 sentinel
USER sentinel

WORKDIR /app/backend
ENV PORT=8000
EXPOSE 8000

# One worker: the realtime SSE hub and the audit/incident/lab-control locks are in-process.
# --no-proxy-headers: client IP comes from CLIENT_IP_HEADER / TRUSTED_PROXIES in the app.
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port \"${PORT}\" --workers 1 --no-proxy-headers"]
