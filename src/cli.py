import argparse
import sqlite3
import sys

import yaml
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from src.reporter import ReportGenerator
from src.scanner import ThreatScanner

console = Console()


def show_banner():
    console.print(
        Panel(
            "[bold cyan]THREATLOG v2.0[/bold cyan]\n"
            "Security Analytics & Threat Intelligence\n"
            "[dim]Developed by Nejamul Haque[/dim]",
            border_style="cyan",
            expand=False,
        )
    )


def show_results(report):
    stats = report["statistics"]
    metadata = report["metadata"]

    summary = Table(
        title="Scan Summary",
        header_style="bold cyan",
    )

    summary.add_column("Metric")
    summary.add_column("Value", justify="right")

    summary.add_row(
        "File",
        Text(metadata["filename"]),
    )

    summary.add_row(
        "Total Logs",
        str(stats["total_logs"]),
    )

    summary.add_row(
        "Parsed Logs",
        str(stats["parsed_logs"]),
    )

    summary.add_row(
        "Invalid Logs",
        str(stats["invalid_logs"]),
    )

    summary.add_row(
        "Incidents",
        str(stats["total_incidents"]),
    )

    summary.add_row(
        "Suspicious IPs",
        str(stats["unique_suspicious_ips"]),
    )

    summary.add_row(
        "Flagged IPs",
        str(stats["flagged_ips"]),
    )

    summary.add_row(
        "Critical Sources",
        str(stats["critical_sources"]),
    )

    summary.add_row(
        "Intelligence Source",
        metadata["intelligence_source"],
    )

    summary.add_row(
        "Threat Feed Size",
        str(metadata["threat_feed_size"]),
    )

    summary.add_row(
        "Scan Duration",
        f"{metadata['duration_seconds']} seconds",
    )

    console.print(summary)

    if not report["incidents"]:
        console.print("[green]No suspicious indicators detected.[/green]")
        return

    table = Table(
        title="Detected Incidents — First 20",
        header_style="bold cyan",
    )

    table.add_column("Line")
    table.add_column("Source IP")
    table.add_column("Indicator")
    table.add_column("Severity")

    colors = {
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "green",
    }

    for incident in report["incidents"][:20]:
        attacks = ", ".join(finding["attack_type"] for finding in incident["findings"])

        severity = incident["severity"]

        table.add_row(
            str(incident["line_number"]),
            Text(incident["ip"]),
            Text(attacks),
            Text(
                severity,
                style=colors.get(severity, "white"),
            ),
        )

    console.print(table)

    risks = Table(
        title="Top Risk Sources",
        header_style="bold magenta",
    )

    risks.add_column("Source IP")
    risks.add_column("Incidents")
    risks.add_column("Risk Score")
    risks.add_column("Risk Level")

    for item in report["correlation"][:10]:
        risks.add_row(
            item["ip"],
            str(item["incident_count"]),
            str(item["risk_score"]),
            item["risk_level"],
        )

    console.print(risks)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="threatlog",
        description=("Advanced Security Log Analysis and Threat Intelligence Platform"),
    )

    parser.add_argument(
        "logfile",
        help="Path to the log file",
    )

    parser.add_argument(
        "--offline",
        action="store_true",
        help="Disable network requests",
    )

    parser.add_argument(
        "--format",
        choices=["json", "csv", "html", "all"],
        default="json",
        help="Report output format",
    )

    parser.add_argument(
        "--output",
        default="reports",
        help="Report output directory",
    )

    parser.add_argument(
        "--rules",
        default=None,
        help="Path to a trusted YAML rules file",
    )

    parser.add_argument(
        "--no-db",
        action="store_true",
        help="Disable database storage",
    )

    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress normal terminal output",
    )

    parser.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high"],
        default="none",
        help="CI/CD severity threshold",
    )

    parser.add_argument(
        "--version",
        action="version",
        version="ThreatLog 2.0.0",
    )

    return parser


def exit_code(report, threshold):
    scores = {
        "NONE": 0,
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
    }

    if threshold == "none":
        return 0

    minimum = scores[threshold.upper()]

    for incident in report["incidents"]:
        if scores[incident["severity"]] >= minimum:
            return 1

    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if not args.quiet:
            show_banner()

        scanner = ThreatScanner(
            offline=args.offline,
            save_database=not args.no_db,
            rules_path=args.rules,
        )

        report = scanner.scan(args.logfile)

        generator = ReportGenerator(args.output)

        files = generator.generate(
            report,
            args.format,
        )

        if not args.quiet:
            show_results(report)

            for path in files:
                console.print(
                    Text(
                        f"Report saved: {path}",
                        style="green",
                    )
                )

        stats = report["statistics"]

        if stats["parsed_logs"] == 0:
            print(
                "Error: no valid log entries parsed.",
                file=sys.stderr,
            )
            return 2

        return exit_code(report, args.fail_on)

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        sqlite3.Error,
        yaml.YAMLError,
    ) as error:
        print(
            f"Error: {error}",
            file=sys.stderr,
        )

        return 2

    except KeyboardInterrupt:
        print(
            "Scan cancelled.",
            file=sys.stderr,
        )
        return 130
