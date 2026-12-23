import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from src.correlation import IncidentCorrelator
from src.database import IncidentDatabase
from src.detector import ThreatDetector
from src.intelligence import ThreatIntelligence
from src.parser import LogParser


class ThreatScanner:
    VERSION = "2.0.0"
    MAX_LINE_LENGTH = 65536

    def __init__(
        self,
        offline=False,
        save_database=True,
        rules_path=None,
        cache_path=None,
        db_path=None,
    ):
        self.parser = LogParser()
        self.detector = ThreatDetector(rules_path)
        self.intelligence = ThreatIntelligence(
            cache_path=cache_path,
            offline=offline,
        )
        self.correlator = IncidentCorrelator()

        self.database = IncidentDatabase(db_path) if save_database else None

    def scan(self, file_path):
        path = Path(file_path)

        if not path.is_file():
            raise FileNotFoundError(f"Log file not found: {path}")

        start = time.perf_counter()

        feed_size = self.intelligence.load()

        incidents = []
        total_logs = 0
        parsed_logs = 0
        invalid_logs = 0

        severity_counts = Counter()
        attack_counts = Counter()

        with path.open(
            encoding="utf-8",
            errors="replace",
        ) as file:
            for line_number, line in enumerate(file, 1):
                if not line.strip():
                    continue

                total_logs += 1

                if len(line) > self.MAX_LINE_LENGTH:
                    invalid_logs += 1
                    continue

                entry = self.parser.parse(
                    line,
                    line_number,
                )

                if entry is None:
                    invalid_logs += 1
                    continue

                parsed_logs += 1

                findings = self.detector.detect(entry)

                reputation = self.intelligence.check_ip(entry.ip)

                if reputation["known_malicious"]:
                    findings.append(
                        {
                            "rule_id": "TI001",
                            "attack_type": "Threat Feed Match",
                            "severity": "MEDIUM",
                        }
                    )

                if not findings:
                    continue

                severity = self.detector.calculate_severity(findings)

                severity_counts[severity] += 1

                for finding in findings:
                    attack_counts[finding["attack_type"]] += 1

                incidents.append(
                    {
                        "line_number": entry.line_number,
                        "ip": entry.ip,
                        "timestamp": entry.timestamp,
                        "method": entry.method,
                        "status": entry.status,
                        "severity": severity,
                        "findings": findings,
                        "reputation": reputation["reputation"],
                        "known_malicious": reputation["known_malicious"],
                    }
                )

        correlated = self.correlator.correlate(incidents)

        database_id = None

        if self.database is not None:
            database_id = self.database.save_scan(
                path.name,
                total_logs,
                incidents,
            )

        duration = round(
            time.perf_counter() - start,
            4,
        )

        return {
            "metadata": {
                "version": self.VERSION,
                "scan_id": str(uuid4()),
                "database_id": database_id,
                "filename": path.name,
                "scanned_at": datetime.now(UTC).isoformat(),
                "duration_seconds": duration,
                "intelligence_source": (self.intelligence.source),
                "threat_feed_size": feed_size,
            },
            "statistics": {
                "total_logs": total_logs,
                "parsed_logs": parsed_logs,
                "invalid_logs": invalid_logs,
                "total_incidents": len(incidents),
                "unique_suspicious_ips": len(correlated),
                "flagged_ips": len(
                    {
                        incident["ip"]
                        for incident in incidents
                        if incident["known_malicious"]
                    }
                ),
                "critical_sources": sum(
                    item["risk_level"] == "CRITICAL" for item in correlated
                ),
                "severity_distribution": dict(severity_counts),
                "attack_distribution": dict(attack_counts),
            },
            "incidents": incidents,
            "correlation": correlated,
        }
