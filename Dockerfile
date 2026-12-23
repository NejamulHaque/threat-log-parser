FROM python:3.12-slim AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

COPY requirements.lock .

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install \
       --no-cache-dir \
       --require-hashes \
       -r requirements.lock


# ==========================================
# Stage 2: Runtime Image
# ==========================================

FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="ThreatLog" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.authors="Nejamul Haque" \
      org.opencontainers.image.description="Security Log Analysis and Threat Intelligence Platform" \
      org.opencontainers.image.source="https://github.com/NejamulHaque/threat-log-parser"

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Create an unprivileged application user
RUN groupadd --gid 10001 threatlog \
    && useradd \
       --uid 10001 \
       --gid 10001 \
       --no-create-home \
       --shell /usr/sbin/nologin \
       threatlog

# Copy installed dependencies
COPY --from=builder /opt/venv /opt/venv

# Copy only required application files
COPY src/ ./src/
COPY config/ ./config/
COPY dashboard/ ./dashboard/
COPY scripts/healthcheck.py ./scripts/healthcheck.py
COPY threat_parser.py .
COPY logs/demo_access.log ./logs/demo_access.log

# Create writable application directories
RUN mkdir -p /app/data /app/reports \
    && chown -R threatlog:threatlog \
       /app/data /app/reports \
    && chmod 750 /app/data /app/reports

# Run as non-root user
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
