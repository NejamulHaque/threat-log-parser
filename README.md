# 🛡️ Python Threat Intelligence Log Parser

An automated cybersecurity auditing tool built in Python that scans web server access logs, detects common attack patterns using Regular Expressions (Regex), and enriches findings with real-time Threat Intelligence feeds.

The parser identifies suspicious requests such as SQL Injection (SQLi), Cross-Site Scripting (XSS), Path Traversal attempts, and automated vulnerability scanners. It exports SIEM-ready JSON reports and supports CI/CD pipelines by returning appropriate exit codes when threats are detected.

---

## 📌 Features

- 🔍 **Regex-Based Attack Detection**
  - SQL Injection (SQLi)
  - Cross-Site Scripting (XSS)
  - Path Traversal
  - Automated vulnerability scanners
    - sqlmap
    - nikto
    - nmap
    - masscan
    - nessus
    - wpscan

- 🌐 **Threat Intelligence Integration**
  - Downloads malicious IP feeds over HTTPS using `urllib`
  - Cross-checks client IP addresses against known malicious actors

- 📄 **JSON Incident Reports**
  - Exports findings as `threat_report.json`
  - Compatible with SIEM and SOC workflows

- 🚀 **CI/CD Ready**
  - Returns exit code **1** when threats are detected
  - Returns exit code **0** when the scan is clean
  - Returns exit code **2** for file-related errors

- ⚡ Lightweight
  - Built entirely with Python's standard library
  - No third-party dependencies required

---

## 📂 Project Structure

```
threat-log-parser/
│
├── threat_parser.py
├── sample_access.log
├── threat_report.json      # Generated automatically
├── README.md
└── LICENSE
```

---

## ⚙️ Requirements

- Python 3.8+
- Internet connection (for downloading the latest threat intelligence feed)

---

## 🚀 Installation

Clone the repository:

```bash
git clone https://github.com/NejamulHaque/threat-log-parser.git
cd threat-log-parser
```

---

## ▶️ Usage

Scan any Apache or Nginx access log:

```bash
python3 threat_parser.py sample_access.log
```

Or scan your own log file:

```bash
python3 threat_parser.py /var/log/apache2/access.log
```

---

## 🔍 Example Access Log

```text
192.168.1.12 - - [03/Aug/2026:10:00:11 +0000] "GET / HTTP/1.1" 200 412

10.0.0.45 - - [03/Aug/2026:10:01:15 +0000] "GET /login?user=admin' OR 1=1-- HTTP/1.1" 401 512

172.16.4.20 - - [03/Aug/2026:10:03:45 +0000] "GET /../../etc/passwd HTTP/1.1" 404 123

8.8.8.8 - - [03/Aug/2026:10:04:33 +0000] "GET /?q=<script>alert(1)</script> HTTP/1.1" 200 512

5.5.5.5 - - [03/Aug/2026:10:05:11 +0000] "GET / HTTP/1.1" 200 123 "-" "sqlmap/1.7"
```

---

## 📊 Example Output

```text
[+] Downloading Threat Intelligence Feed...
[+] Loaded 12000 malicious IPs

========== Scan Summary ==========
Incidents Found : 4
JSON Report     : threat_report.json

[!] Threats detected.
```

---

## 📄 Example JSON Report

```json
{
    "scan_metadata": {
        "file_scanned": "sample_access.log",
        "total_incidents": 4
    },
    "incidents": [
        {
            "line_number": 2,
            "client_ip": "10.0.0.45",
            "attack_vectors": [
                "SQL_Injection"
            ],
            "known_malicious_actor": false,
            "raw_log_sample": "10.0.0.45 - - [03/Aug/2026:10:01:15 +0000] \"GET /login?user=admin' OR 1=1-- HTTP/1.1\" 401 512"
        }
    ]
}
```

---

## 🧠 Detection Engine

The parser uses Regular Expressions (Regex) to identify common web application attacks.

| Attack Type | Detection |
|-------------|-----------|
| SQL Injection | `UNION`, `SELECT`, `DROP`, `OR 1=1`, `'--` |
| Cross-Site Scripting | `<script>`, `javascript:`, `alert()` |
| Path Traversal | `../`, `..\`, `%2e%2e` |
| Vulnerability Scanners | sqlmap, nikto, nmap, masscan, nessus |

---

## 🌐 Threat Intelligence Feed

The parser automatically downloads an up-to-date list of known malicious IP addresses and compares every client IP against the feed.

This enables rapid identification of requests originating from known malicious infrastructure.

---

## 📈 Exit Codes

| Exit Code | Meaning |
|-----------|---------|
| 0 | No threats detected |
| 1 | Threats detected |
| 2 | Log file not found or invalid |

These exit codes make the parser easy to integrate into:

- GitHub Actions
- Jenkins
- GitLab CI/CD
- Azure DevOps
- SOC Automation
- SIEM Pipelines

---
<!--
## 💡 Future Improvements

- IPv6 support
- YARA rule integration
- VirusTotal API lookup
- AbuseIPDB integration
- Email and Slack alerting
- HTML dashboard
- PDF incident reports
- Multi-threaded log processing
- Live log monitoring
- Docker support
-->
---

## 🤝 Contributing

Contributions are welcome!

1. Fork the repository
2. Create a feature branch

```bash
git checkout -b feature/new-feature
```

3. Commit your changes

```bash
git commit -m "Add new detection feature"
```

4. Push your branch

```bash
git push origin feature/new-feature
```

5. Open a Pull Request

---

## 📜 License

This project is licensed under the MIT License.

---

# 👨‍💻 Author

**Nejamul Haque**

- GitHub: https://github.com/NejamulHaque

---

## ⭐ Support

If you found this project useful:

⭐ Star this repository

🍴 Fork it

🐛 Report issues

💡 Submit feature requests

---

<div align="center">

**Built with ❤️ using Python**

**Making Security Automation Simple**

⭐ Star this repository if you found it useful!

</div>
