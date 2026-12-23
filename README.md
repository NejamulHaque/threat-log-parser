
# ThreatLog v2.0.0

### Security Log Analysis & Threat Intelligence Platform

![Python](https://img.shields.io/badge/Python-3.12-blue)
![Flask](https://img.shields.io/badge/Flask-Web_Framework-black)
![Docker](https://img.shields.io/badge/Docker-Containerized-2496ED)
![DevSecOps](https://img.shields.io/badge/DevSecOps-Security_First-green)
![SQLite](https://img.shields.io/badge/Database-SQLite-003B57)
![Version](https://img.shields.io/badge/Version-2.0.0-orange)

A modular cybersecurity platform designed to automate security
log analysis, identify suspicious activity, correlate incidents,
enrich threat intelligence, and generate actionable security reports.

Developed as a practical cybersecurity and DevSecOps engineering project.

---

## Table of Contents

- Overview
- Objectives
- Key Features
- System Architecture
- Technology Stack
- Threat Detection
- Security Architecture
- Installation
- Docker Deployment
- CLI Usage
- API Endpoints
- DevSecOps Pipeline
- Testing
- Project Structure
- Limitations
- Future Roadmap
- Author
- Disclaimer

---

## Overview

ThreatLog is a Python-based security log analysis and threat
intelligence platform that helps analysts identify potentially
malicious activity in web server access logs.

The platform combines configurable detection rules, IP reputation
analysis, incident correlation, secure reporting, persistent
storage, and a role-based Security Operations Center (SOC)
dashboard.

ThreatLog demonstrates security automation, application security,
container hardening, and DevSecOps engineering principles.

It is an educational security analysis platform, not a complete
enterprise SIEM or intrusion prevention system.

---

## Objectives

- Automate web server security log analysis.
- Identify common web attack indicators.
- Enrich incidents with IP reputation information.
- Correlate suspicious activity across log entries.
- Generate structured security reports.
- Provide secure role-based dashboard access.
- Maintain security audit records.
- Integrate automated security testing into CI workflows.
- Demonstrate secure containerized application deployment.

---

## Key Features

### Threat Detection

- SQL Injection (SQLi) indicators
- Cross-Site Scripting (XSS) indicators
- Path Traversal attempts
- Security scanner identification
- Sensitive configuration file discovery
- Suspicious IP reputation matching
- Configurable YAML-based detection rules
- IPv4 and IPv6 address validation
- URL decoding
- Invalid log entry identification

### Threat Intelligence

- IP reputation feed integration
- Local intelligence caching
- Offline analysis support
- Suspicious source identification
- Incident correlation
- Risk-based source prioritization

### SOC Dashboard

- Security statistics
- Incident monitoring
- Severity distribution
- Attack distribution
- Incident filtering and searching
- Security log uploads
- JSON, CSV and HTML reports
- Administrative audit dashboard
- Role-based user access

### Application Security

- Argon2id password hashing
- Flask-Login authentication
- Role-Based Access Control (RBAC)
- Server-side SQLite sessions
- Session identifier rotation
- Session revocation
- Idle and absolute session expiration
- CSRF protection
- Request rate limiting
- Secure file upload validation
- Concurrent scan protection
- Security response headers
- Security audit logging

### Container Security

- Multi-stage Docker build
- Alpine-based Python runtime
- Hash-verified Python dependencies
- Non-root execution
- Read-only root filesystem
- Restricted Linux capabilities
- No privilege escalation
- Resource limits
- Persistent Docker volumes
- Container health checks

---

## System Architecture

```mermaid
flowchart TD
    A[Security Analyst] --> B[Flask SOC Dashboard]
    B --> C[Authentication and RBAC]
    C --> D[Secure Upload Validator]
    D --> E[Log Parser]
    E --> F[Threat Detection Engine]
    F --> G[Threat Intelligence]
    G --> H[Incident Correlation]
    H --> I[(SQLite Database)]
    H --> J[Report Generator]
    I --> K[Security Dashboard]
    J --> L[JSON CSV HTML Reports]
    C --> M[Security Audit Logger]
    M --> I
```

---

## Technology Stack

| Category | Technology |
|----------|------------|
| Programming Language | Python 3.12 |
| Backend Framework | Flask |
| Production Server | Gunicorn |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Detection Engine | Regular Expressions |
| Configuration | YAML |
| Authentication | Flask-Login |
| Password Hashing | Argon2id |
| Rate Limiting | Flask-Limiter |
| Containerization | Docker |
| Container Orchestration | Docker Compose |
| Version Control | Git and GitHub |
| CI Automation | GitHub Actions |
| Automated Testing | Pytest |
| Code Quality | Ruff |
| SAST | Bandit |
| SCA | pip-audit |
| Secret Scanning | Gitleaks |
| Container Scanning | Trivy |
| DAST | OWASP ZAP |
| SBOM | CycloneDX |

---

## Threat Detection

ThreatLog uses configurable regular-expression rules stored
in `config/rules.yaml`.

| Rule | Attack Category | Severity |
|------|-----------------|----------|
| SQL001 | SQL Injection | HIGH |
| XSS001 | Cross-Site Scripting | HIGH |
| PTR001 | Path Traversal | HIGH |
| SCN001 | Security Scanner | MEDIUM |
| CFG001 | Sensitive File Discovery | MEDIUM |
| TI001 | Threat Intelligence Match | MEDIUM |

Detection results represent suspicious indicators rather
than definitive proof of successful exploitation.

### Incident Correlation

Incidents are grouped by source IP address.

The correlation engine considers:

- Number of detected incidents
- Number of distinct attack categories
- IP reputation
- Repeated suspicious activity

Risk scores are calculated using a custom heuristic:

```text
Risk Score = min(
    100,
    Incident Count × 10
    + Distinct Attack Types × 15
    + Reputation Bonus
)
```

A flagged IP receives a reputation bonus of 30 points.

| Risk Score | Risk Level |
|------------|------------|
| 75–100 | CRITICAL |
| 50–74 | HIGH |
| 25–49 | MEDIUM |
| 0–24 | LOW |

The score is a project-specific prioritization heuristic,
not a standardized CVSS score.

---

## Security Architecture

### Role-Based Access Control

| Permission | Admin | Analyst | Viewer |
|------------|:-----:|:-------:|:------:|
| View Dashboard | Yes | Yes | Yes |
| View Statistics | Yes | Yes | Yes |
| View Incidents | Yes | Yes | Yes |
| Upload and Scan Logs | Yes | Yes | No |
| Generate Reports | Yes | Yes | No |
| Download Reports | Yes | Yes | No |
| View Security Audit | Yes | No | No |

### Session Security

| Configuration | Value |
|---------------|-------|
| Session Storage | SQLite |
| Idle Timeout | 15 minutes |
| Absolute Timeout | 30 minutes |
| HttpOnly Cookie | Enabled |
| SameSite Policy | Strict |
| Secure Cookie | HTTPS configuration required |
| Session Rotation | On authentication |
| Session Revocation | On logout |

### Upload Security

- Maximum file size: 5 MiB
- Supported extensions: `.log`, `.txt`, `.json`, `.jsonl`
- UTF-8 content validation
- Filename validation
- Binary file signature checks
- Control character validation
- Log line length restrictions
- Temporary file processing
- Concurrent scan protection

### Audit Logging

The audit subsystem records security-relevant events,
including:

- Successful and failed authentication
- User logout
- Unauthorized access
- CSRF validation failures
- Rate limit violations
- Scan initiation and completion
- Scan failures
- Report downloads
- Application errors

---

## Installation

### Prerequisites

- Python 3.12
- Git
- Docker and Docker Compose (recommended)

### Clone the Repository

```bash
git clone https://github.com/NejamulHaque/threat-log-parser.git

cd threat-log-parser
```

### Create a Virtual Environment

```bash
python3.12 -m venv .venv

source .venv/bin/activate
```

### Install Dependencies

```bash
python -m pip install --require-hashes -r requirements.lock
```

For development:

```bash
python -m pip install --require-hashes -r requirements-dev.lock
```

### Create an Administrator

```bash
python -m scripts.create_admin
```

### Start the Local Dashboard

```bash
python -m dashboard.app
```

Open:

http://127.0.0.1:5000

The local Flask server is intended for development.

---

## Docker Deployment

Create a local environment file:

```bash
cp .env.example .env
```

Generate a secure application secret for a fresh installation:

```bash
python -c 'import secrets; print("THREATLOG_SECRET=" + secrets.token_hex(32))' > .env

chmod 600 .env
```

Do not overwrite an existing deployment secret unnecessarily.

Build and start the application:

```bash
docker compose build --pull

docker compose up -d
```

Create an administrator inside the container if the database
does not already contain one:

```bash
docker compose exec threatlog python -m scripts.create_admin
```

Verify the deployment:

```bash
docker compose ps

curl http://127.0.0.1:8080/api/health
```

Dashboard:

http://127.0.0.1:8080

Administrative Audit Center:

http://127.0.0.1:8080/admin/audit

Stop the deployment:

```bash
docker compose down
```

Avoid deleting persistent volumes unless the stored data
is no longer required.

---

## CLI Usage

Analyze a sample access log:

```bash
python threat_parser.py logs/demo_access.log
```

Run offline analysis:

```bash
python threat_parser.py logs/demo_access.log --offline
```

Generate all report formats:

```bash
python threat_parser.py logs/demo_access.log \
    --offline \
    --format all
```

Analyze without database persistence:

```bash
python threat_parser.py logs/demo_access.log \
    --offline \
    --no-db
```

Use security findings as a CI failure condition:

```bash
python threat_parser.py logs/demo_access.log \
    --offline \
    --fail-on high
```

Display available options:

```bash
python threat_parser.py --help
```

### CLI Exit Codes

| Exit Code | Meaning |
|-----------|---------|
| 0 | Scan completed without triggering failure policy |
| 1 | Configured security severity threshold reached |
| 2 | Processing or configuration error |
| 130 | Execution interrupted |

---

## API Endpoints

| Method | Endpoint | Access |
|--------|----------|--------|
| GET | `/api/health` | Public |
| GET | `/` | Authenticated |
| GET/POST | `/login` | Public |
| POST | `/logout` | Authenticated |
| GET | `/api/statistics` | Authorized users |
| GET | `/api/incidents` | Authorized users |
| POST | `/api/scan` | Admin / Analyst |
| GET | `/api/reports/<filename>` | Admin / Analyst |
| GET | `/admin/audit` | Admin |
| GET | `/api/admin/audit/logs` | Admin |
| GET | `/api/admin/audit/statistics` | Admin |

State-changing requests require appropriate CSRF validation.

---

## DevSecOps Pipeline

ThreatLog integrates automated security and quality checks
into its GitHub Actions workflows.

```mermaid
flowchart TD
    A[Git Push or Pull Request] --> B[Code Quality]
    A --> C[Application Security]
    A --> D[Secret Scanning]
    B --> E[Automated Tests]
    C --> F[Docker Build]
    D --> F
    E --> F
    F --> G[Trivy Security Scan]
    G --> H[SBOM Generation]
    H --> I[Runtime Smoke Tests]
    I --> J[Security Gate]
    A --> K[OWASP ZAP DAST Workflow]
```

| Security Stage | Tool |
|----------------|------|
| Linting | Ruff |
| Formatting | Ruff |
| Unit Testing | Pytest |
| Integration Testing | Pytest |
| Coverage | pytest-cov |
| Static Security Analysis | Bandit |
| Dependency Analysis | pip-audit |
| Secret Detection | Gitleaks |
| Container Analysis | Trivy |
| Dynamic Security Analysis | OWASP ZAP |
| Component Inventory | CycloneDX SBOM |

The CI workflow is designed to reject changes that fail
configured security and quality gates.

The current project focuses on continuous integration and
security verification. Automated cloud deployment is future work.

---

## Testing

Run the complete test suite:

```bash
python -m pytest -v
```

Run tests with coverage:

```bash
python -m pytest \
    --cov=src \
    --cov=dashboard \
    --cov-report=term-missing \
    --cov-report=html \
    --cov-fail-under=75
```

### Code Quality

```bash
ruff check .

ruff format --check .
```

### Application Security

```bash
bandit -r src dashboard

pip-audit

gitleaks git . --redact
```

### Container Security

```bash
trivy image \
    --scanners vuln,secret \
    --severity HIGH,CRITICAL \
    --exit-code 1 \
    threatlog:2.0.0
```

### Software Bill of Materials

```bash
mkdir -p reports/security

trivy image \
    --format cyclonedx \
    --output reports/security/sbom.json \
    threatlog:2.0.0
```

### Runtime Smoke Testing

```bash
bash scripts/smoke_test.sh
```

Consult the latest GitHub Actions results for verified
test and security scan outcomes.

---

## Project Structure

```text
threat-log-parser/
├── .github/
│   └── workflows/
├── config/
│   └── rules.yaml
├── dashboard/
│   ├── app.py
│   ├── auth.py
│   ├── admin.py
│   ├── audit.py
│   ├── rate_limit.py
│   ├── templates/
│   └── static/
├── src/
│   ├── parser.py
│   ├── detector.py
│   ├── intelligence.py
│   ├── correlation.py
│   ├── database.py
│   ├── scanner.py
│   ├── reporter.py
│   ├── cli.py
│   └── security/
│       ├── authentication.py
│       ├── authorization.py
│       ├── audit.py
│       ├── validators.py
│       ├── sessions.py
│       └── concurrency.py
├── scripts/
├── tests/
├── docs/
├── logs/
│   └── demo_access.log
├── data/
├── reports/
├── Dockerfile
├── compose.yaml
├── Makefile
├── pyproject.toml
├── requirements.txt
├── requirements.lock
├── requirements-dev.txt
├── requirements-dev.lock
├── threat_parser.py
└── README.md
```

Runtime data and generated reports are excluded from version control.

---

## Dashboard Screenshots

Screenshots of the following interfaces should be added
after successful deployment:

- SOC Dashboard
- Authentication Interface
- Threat Analysis Results
- Security Audit Center
- GitHub Actions Security Pipeline

Use synthetic demonstration data and remove sensitive information
before publishing screenshots.

---

## Limitations

- Rule-based detection may produce false positives and negatives.
- IP reputation information may become outdated.
- Dashboard scans depend on available cached intelligence.
- SQLite is intended for a single-instance deployment.
- Rate limiting and scan concurrency controls are process-local
  under the default configuration.
- Audit records are not cryptographically tamper-proof.
- Analysts share a common incident workspace.
- Baseline DAST does not comprehensively test authenticated routes.
- Production deployment requires HTTPS and additional operational
  security controls.

---

## Future Roadmap

- Authenticated OWASP ZAP testing
- PostgreSQL database integration
- Redis-backed distributed rate limiting
- Background scan processing
- Centralized security audit storage
- Improved threat intelligence integration
- Log retention and data lifecycle management
- AWS cloud deployment
- Terraform Infrastructure as Code
- Kubernetes deployment
- Prometheus and Grafana monitoring
- Automated secure delivery pipeline

---

## Author

### Nejamul Haque

B.Tech Computer Science and Engineering

Teerthanker Mahaveer University, Moradabad, India

DevSecOps | Cloud Security | Security Automation

- GitHub: https://github.com/NejamulHaque
- Portfolio: https://nejamulhaque.vercel.app
- Repository: https://github.com/NejamulHaque/threat-log-parser

---

## Acknowledgements

- OWASP
- Python Software Foundation
- Flask Community
- Docker Community
- GitHub Actions
- IPsum Threat Intelligence Project
- Aqua Security Trivy

---

## License

Refer to the repository LICENSE file, if provided.

---

## Disclaimer

ThreatLog is developed for educational, defensive cybersecurity,
security research, and authorized log analysis purposes.

Only analyze logs and systems for which you have appropriate
authorization.

Detection results should be reviewed by qualified personnel
before taking operational security actions.

---

**ThreatLog — Analyze. Detect. Correlate. Secure.**
