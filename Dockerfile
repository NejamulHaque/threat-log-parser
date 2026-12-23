ARG PYTHON_IMAGE=python:3.12-slim-bookworm

FROM ${PYTHON_IMAGE} AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

# Install hash-verified Python dependencies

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

# OCI image metadata

LABEL org.opencontainers.image.title="ThreatLog" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.authors="Nejamul Haque" \
      org.opencontainers.image.description="Security Log Analysis and Threat Intelligence Platform" \
      org.opencontainers.image.source="https://github.com/NejamulHaque/threat-log-parser"

# Runtime configuration

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# ============================================================
# OPERATING SYSTEM SECURITY UPDATES
# ============================================================

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# ============================================================
# NON-ROOT USER CONFIGURATION
# ============================================================

RUN groupadd --gid 10001 threatlog \
    && useradd \
        --uid 10001 \
        --gid 10001 \
        --no-create-home \
        --shell /usr/sbin/nologin \
        threatlog

# ============================================================
# APPLICATION DEPENDENCIES
# ============================================================

COPY --from=builder /opt/venv /opt/venv

# ============================================================
# APPLICATION SOURCE CODE
# ============================================================

COPY src/ ./src/
COPY config/ ./config/
COPY dashboard/ ./dashboard/
COPY scripts/healthcheck.py ./scripts/healthcheck.py
COPY threat_parser.py .
COPY logs/demo_access.log ./logs/demo_access.log

# ============================================================
# DIRECTORY PERMISSIONS
# ============================================================

RUN mkdir -p /app/data /app/reports \
    && chown -R threatlog:threatlog \
        /app/data \
        /app/reports \
    && chmod 750 \
        /app/data \
        /app/reports

# ============================================================
# RUNTIME SECURITY
# ============================================================

USER 10001:10001

EXPOSE 8000

# ============================================================
# HEALTH MONITORING
# ============================================================

HEALTHCHECK --interval=30s \
            --timeout=5s \
            --start-period=20s \
            --retries=3 \
    CMD ["python", "scripts/healthcheck.py"]

# ============================================================
# PRODUCTION WSGI SERVER
# ============================================================

CMD ["gunicorn", \
     "--bind", "0.0.0.0:8000", \
     "--workers", "1", \
     "--threads", "2", \
     "--timeout", "120", \
     "--worker-tmp-dir", "/tmp", \
     "--access-logfile", "-", \
     "--error-logfile", "-", \
     "dashboard.app:create_app()"]
