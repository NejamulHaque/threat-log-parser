
# ThreatLog v2.0 — STRIDE Threat Model

## Project Information

- Developer: Nejamul Haque
- Portfolio: https://nejamulhaque.vercel.app
- Repository: https://github.com/NejamulHaque/threat-log-parser
- Framework: STRIDE

## Protected Assets

- User accounts
- Password hashes
- Server-side sessions
- Security incidents
- Audit records
- Uploaded security logs
- Generated reports
- Threat intelligence data
- Application secrets

## Threat Actors

- Unauthenticated external users
- Malicious authenticated users
- Compromised user accounts
- Users attempting privilege escalation
- Automated abusive clients

## Trust Boundaries

1. Browser to Flask application.
2. Application to upload processing engine.
3. Application to persistent database.
4. Application to report storage.
5. Threat intelligence feed to local cache.
6. CI/CD pipeline to external dependencies.

## STRIDE Assessment

### Spoofing

Threat: Account impersonation and session theft.

Controls:
- Argon2id password hashing
- Authentication rate limiting
- Session rotation
- Server-side session revocation
- Session expiration

### Tampering

Threat: Modification of security data.

Controls:
- Parameterized SQL queries
- Role-based access control
- CSRF validation
- Restricted filesystem permissions

Residual risk:
- Database administrators can modify audit records.
- Cryptographic audit integrity is not implemented.

### Repudiation

Threat: Users deny performing security actions.

Controls:
- Security audit events
- UTC timestamps
- Request identifiers
- Authenticated user identifiers

Residual risk:
- Audit writes may fail.
- Audit logs are not independently tamper-evident.

### Information Disclosure

Threat: Unauthorized exposure of logs or reports.

Controls:
- Restricted API routes
- Role-based report downloads
- No-store response headers
- HttpOnly cookies
- Audit metadata allowlist

Residual risk:
- Persistent database and reports are not encrypted
  by the application.
- Analysts share access to reports under the
  current workspace authorization model.

### Denial of Service

Threat: Resource exhaustion through repeated uploads.

Controls:
- Maximum upload size
- Maximum line length and count
- Request rate limiting
- Concurrent scan gate
- Docker resource limits

Residual risk:
- Concurrency protection is process-local.
- Rate limiting uses local memory.
- Database and report retention limits are pending.

### Elevation of Privilege

Threat: Unauthorized administrative operations.

Controls:
- Server-side RBAC
- Default-deny authentication
- Permission-specific API decorators
- Automated authorization tests

## Verification Methods

- pytest security integration tests
- Bandit static analysis
- pip-audit dependency analysis
- Gitleaks secret scanning
- Trivy container analysis
- OWASP ZAP dynamic analysis

## Security Assumptions

- Deployment uses trusted infrastructure.
- Production traffic uses HTTPS.
- Application secrets are externally managed.
- Uploaded logs are authorized for analysis.
- The application runs with one worker process.

## Verification Status

Implementation proposed.
Automated verification and residual risk review pending.
