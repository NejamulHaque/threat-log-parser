
ARG PYTHON_IMAGE=python:3.12-alpine


# ============================================================
# Stage 1: Dependency Builder
# ============================================================

FROM ${PYTHON_IMAGE} AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

# Copy hash-verified dependency lockfile
COPY requirements.lock .

# Install production dependencies
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install \
       --no-cache-dir \
       --require-hashes \
       -r requirements.lock

# Verify dependency compatibility
RUN /opt/venv/bin/python -m pip check


# ============================================================
# Stage 2: Hardened Runtime Image
# ============================================================

FROM ${PYTHON_IMAGE} AS runtime

LABEL org.opencontainers.image.authors="Nejamul Haque" \
      org.opencontainers.image.title="ThreatLog" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.description="Security Log Analysis and Threat Intelligence Platform" \
      org.opencontainers.image.url="https://nejamulhaque.vercel.app" \
      org.opencontainers.image.source="https://github.com/NejamulHaque/threat-log-parser"

# Runtime environment
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app


# ============================================================
# Operating System Security Updates
# ============================================================

RUN apk upgrade --no-cache


# ============================================================
# Non-Root Application User
# ============================================================

RUN addgroup -S -g 10001 threatlog \
    && adduser \
       -S \
       -D \
       -H \
       -u 10001 \
       -G threatlog \
       -s /sbin/nologin \
       threatlog


# ============================================================
# Copy Production Dependencies
# ============================================================

COPY --from=builder /opt/venv /opt/venv


# ============================================================
# Runtime Dependency Verification
# ============================================================

RUN python -c "\
import flask; \
import flask_login; \
import flask_limiter; \
import flask_wtf; \
import argon2; \
import gunicorn; \
import yaml; \
import rich; \
import sqlite3; \
import ssl; \
print('All ThreatLog runtime dependencies verified'); \
print('SQLite version:', sqlite3.sqlite_version); \
print('OpenSSL version:', ssl.OPENSSL_VERSION)"


# ============================================================
# Copy Application Files
# ============================================================

COPY src/ ./src/
COPY config/ ./config/
COPY dashboard/ ./dashboard/
COPY scripts/ ./scripts/
COPY threat_parser.py ./
COPY logs/demo_access.log ./logs/demo_access.log


# ============================================================
# Writable Application Directories
# ============================================================

RUN mkdir -p /app/data /app/reports \
    && chown -R threatlog:threatlog \
       /app/data /app/reports \
    && chmod 750 /app/data /app/reports


# ============================================================
# Runtime Security
# ============================================================

USER 10001:10001


# ============================================================
# Application Import Verification
# ============================================================

RUN python -c "\
from dashboard.app import create_app; \
from src.security.authentication import AuthenticationManager; \
from src.security.authorization import require_permission; \
from src.security.validators import UploadValidator; \
from src.security.sessions import init_sessions; \
from src.security.concurrency import ScanGate; \
print('ThreatLog application imports verified')"


# ============================================================
# Application Port
# ============================================================

EXPOSE 8000


# ============================================================
# Container Health Check
# ============================================================

HEALTHCHECK --interval=30s \
            --timeout=5s \
            --start-period=20s \
            --retries=3 \
    CMD ["python", "scripts/healthcheck.py"]


# ============================================================
# Production WSGI Server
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
