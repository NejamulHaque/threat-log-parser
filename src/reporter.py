import csv
import json
from html import escape
from pathlib import Path


class ReportGenerator:
    def __init__(self, output_dir="reports"):
        self.output_dir = Path(output_dir)

        self.output_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

    def report_path(self, report, extension):
        scan_id = report["metadata"]["scan_id"]

        return self.output_dir / (f"threat_report_{scan_id}.{extension}")

    def generate_json(self, report):
        path = self.report_path(report, "json")

        with path.open(
            "w",
            encoding="utf-8",
        ) as file:
            json.dump(
                report,
                file,
                indent=4,
                ensure_ascii=False,
            )

        return path

    @staticmethod
    def safe_csv(value):
        text = str(value)

        if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(
            ("\t", "\r", "\n")
        ):
            return "'" + text

        return text

    def generate_csv(self, report):
        path = self.report_path(report, "csv")

        with path.open(
            "w",
            newline="",
            encoding="utf-8",
        ) as file:
            writer = csv.writer(file)

            writer.writerow(
                [
                    "Line Number",
                    "Source IP",
                    "Timestamp",
                    "HTTP Method",
                    "HTTP Status",
                    "Severity",
                    "Attack Types",
                    "IP Reputation",
                ]
            )

            for incident in report["incidents"]:
                attacks = ", ".join(
                    finding["attack_type"] for finding in incident["findings"]
                )

                values = [
                    incident["line_number"],
                    incident["ip"],
                    incident["timestamp"],
                    incident["method"],
                    incident["status"],
                    incident["severity"],
                    attacks,
                    incident["reputation"],
                ]

                writer.writerow([self.safe_csv(value) for value in values])

        return path

    def generate_html(self, report):
        path = self.report_path(report, "html")

        stats = report["statistics"]
        metadata = report["metadata"]

        rows = []

        for incident in report["incidents"]:
            attacks = ", ".join(
                finding["attack_type"] for finding in incident["findings"]
            )

            severity = incident["severity"]

            color = {
                "HIGH": "#f87171",
                "MEDIUM": "#fbbf24",
                "LOW": "#4ade80",
            }.get(severity, "#94a3b8")

            rows.append(f"""
                <tr>
                    <td>{incident["line_number"]}</td>
                    <td>{escape(incident["ip"])}</td>
                    <td>{escape(attacks)}</td>
                    <td style="color:{color}">
                        {escape(severity)}
                    </td>
                    <td>
                        {escape(incident["reputation"])}
                    </td>
                </tr>
            """)

        table_rows = "".join(rows)

        html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1">
<title>ThreatLog Security Report</title>

<style>
* {{ box-sizing: border-box; }}

body {{
    background: #0b1120;
    color: #e2e8f0;
    font-family: Arial, sans-serif;
    padding: 24px;
    margin: 0;
}}

.container {{
    max-width: 1200px;
    margin: auto;
}}

h1 {{ color: #38bdf8; }}

.subtitle {{ color: #94a3b8; }}

.cards {{
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(180px, 1fr));
    gap: 16px;
    margin: 30px 0;
}}

.card {{
    background: #172033;
    padding: 24px;
    border: 1px solid #334155;
    border-radius: 12px;
}}

.value {{
    font-size: 32px;
    font-weight: bold;
    color: #38bdf8;
    margin-top: 12px;
}}

.table-wrapper {{ overflow-x: auto; }}

table {{
    width: 100%;
    border-collapse: collapse;
    background: #172033;
}}

th, td {{
    padding: 14px;
    text-align: left;
    border-bottom: 1px solid #334155;
}}

th {{
    color: #38bdf8;
    background: #1e293b;
}}

footer {{
    margin-top: 30px;
    color: #94a3b8;
    font-size: 13px;
}}
</style>
</head>

<body>
<div class="container">

<h1>THREATLOG v2.0</h1>

<p class="subtitle">
    Security Analytics & Threat Intelligence
</p>

<p>
    File: {escape(metadata["filename"])}<br>
    Scan time: {escape(metadata["scanned_at"])}<br>
    Intelligence source:
    {escape(metadata["intelligence_source"])}
</p>

<div class="cards">

    <div class="card">
        Logs Analyzed
        <div class="value">
            {stats["total_logs"]}
        </div>
    </div>

    <div class="card">
        Suspicious Incidents
        <div class="value">
            {stats["total_incidents"]}
        </div>
    </div>

    <div class="card">
        Flagged IPs
        <div class="value">
            {stats["flagged_ips"]}
        </div>
    </div>

    <div class="card">
        Critical Sources
        <div class="value">
            {stats["critical_sources"]}
        </div>
    </div>

</div>

<h2>Detected Security Incidents</h2>

<div class="table-wrapper">
<table>
<thead>
<tr>
    <th>Line</th>
    <th>Source IP</th>
    <th>Attack Indicators</th>
    <th>Severity</th>
    <th>Reputation</th>
</tr>
</thead>

<tbody>
{table_rows}
</tbody>
</table>
</div>

<footer>
    Generated by ThreatLog v2.0.
    Indicators require analyst verification.
</footer>

</div>
</body>
</html>
"""

        path.write_text(
            html,
            encoding="utf-8",
        )

        return path

    def generate(self, report, report_format="json"):
        if report_format == "json":
            return [self.generate_json(report)]

        if report_format == "csv":
            return [self.generate_csv(report)]

        if report_format == "html":
            return [self.generate_html(report)]

        if report_format == "all":
            return [
                self.generate_json(report),
                self.generate_csv(report),
                self.generate_html(report),
            ]

        raise ValueError("Unsupported report format")
