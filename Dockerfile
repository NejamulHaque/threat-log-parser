ARG PYTHON_IMAGE=python:3.12-alpine


FROM ${PYTHON_IMAGE} AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

COPY requirements.lock .

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install \
        --no-cache-dir \
        --require-hashes \
        -r requirements.lock

# ============================================================
# STAGE 2: HARDENED RUNTIME
# ============================================================

FROM ${PYTHON_IMAGE} AS runtime

LABEL org.opencontainers.image.title="ThreatLog" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.authors="Nejamul Haque" \
      org.opencontainers.image.description="Security Log Analysis and Threat Intelligence Platform" \
      org.opencontainers.image.source="https://github.com/NejamulHaque/threat-log-parser"

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install available OS security updates

RUN apk upgrade --no-cache

# Create non-root user

RUN addgroup -S -g 10001 threatlog \
    && adduser -S -D -H \
        -u 10001 \
        -G threatlog \
        -s /sbin/nologin \
        threatlog

# Copy application dependencies

COPY --from=builder /opt/venv /opt/venv

# Copy application source

COPY src/ ./src/
COPY config/ ./config/
COPY dashboard/ ./dashboard/
COPY scripts/healthcheck.py ./scripts/healthcheck.py
COPY threat_parser.py .
COPY logs/demo_access.log ./logs/demo_access.log

# Configure writable directories

RUN mkdir -p /app/data /app/reports \
    && chown -R threatlog:threatlog \
        /app/data /app/reports \
    && chmod 750 /app/data /app/reports

# Verify essential runtime dependencies

RUN python -c "import flask, yaml, rich, sqlite3, ssl; print('Runtime dependencies verified'); print('SQLite:', sqlite3.sqlite_version)"

# Enforce non-root execution

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s \
            --timeout=5s \
            --start-period=20s \
            --retries=3 \
    CMD ["python", "scripts/healthcheck.py"]

CMD ["gunicorn", \
     "--bind", "0.0.0.0:8000", \
     "--workers", "1", \
     "--threads", "2", \
     "--timeout", "120", \
     "--worker-tmp-dir", "/tmp", \
     "--access-logfile", "-", \
     "--error-logfile", "-", \
     "dashboard.app:create_app()"]
