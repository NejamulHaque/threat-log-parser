
# ThreatLog — Upload Security Policy

## Project Information

- Project: ThreatLog SOC Platform
- Version: 2.0.0
- Developer: Nejamul Haque
- Portfolio: https://nejamulhaque.vercel.app
- Repository: https://github.com/NejamulHaque/threat-log-parser

## Security Objective

Prevent unsupported file uploads, unsafe filenames,
binary content processing and excessive resource usage.

## Upload Restrictions

- Allowed extensions: LOG, TXT, JSON, JSONL
- Maximum file size: 5 MiB
- Maximum filename length: 128 characters
- Maximum line length: 65,536 bytes
- Maximum line count: 100,000
- Required encoding: UTF-8
- Empty files are rejected.
- Recognized binary signatures are rejected.
- Null bytes are rejected.
- Unsafe filenames are rejected.
- Unexpected ASCII control characters are rejected.

## Security Principles

- Never trust client-supplied filenames.
- Never rely exclusively on file extensions.
- Never execute uploaded content.
- Treat uploaded logs as untrusted data.
- Preserve attack indicators for threat analysis.
- Avoid storing raw uploaded logs permanently.
- Enforce server-side authentication and authorization.
- Record rejected uploads through the audit engine.

## Known Limitations

- File signature detection is not antivirus scanning.
- UTF-8 validation does not prove that a file is safe.
- File extensions do not guarantee valid log structure.
- JSON structure is validated by the parsing layer.
- Validation uses bounded in-memory reads.
- Resource limits must also be enforced during scanning.
- Concurrent upload protection requires further work.

## Implementation Status

The standalone upload validator is implemented
in Stage 7.5.1.

Flask upload integration and audit event integration
are scheduled for Stage 7.5.2.

Automated verification is pending.
