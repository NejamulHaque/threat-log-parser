import re
from pathlib import Path
from typing import ClassVar

import yaml


class ThreatDetector:
    SEVERITY_SCORE: ClassVar[dict[str, int]] = {
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
    }

    def __init__(self, rules_path=None):

        if rules_path is None:
            rules_path = Path(__file__).resolve().parents[1] / "config" / "rules.yaml"

        with open(rules_path, encoding="utf-8") as file:
            config = yaml.safe_load(file)

        self.rules = []

        for rule in config["rules"]:
            if rule["field"] not in {"path", "user_agent"}:
                raise ValueError("Unsupported rule field")

            if rule["severity"] not in self.SEVERITY_SCORE:
                raise ValueError("Invalid severity")

            self.rules.append({**rule, "compiled": re.compile(rule["pattern"])})

    def detect(self, entry):

        findings = []

        for rule in self.rules:
            value = getattr(entry, rule["field"], "")

            if rule["compiled"].search(value):
                findings.append(
                    {
                        "rule_id": rule["id"],
                        "attack_type": rule["name"],
                        "severity": rule["severity"],
                    }
                )

        return findings

    def calculate_severity(self, findings):

        if not findings:
            return "NONE"

        return max((item["severity"] for item in findings), key=self.SEVERITY_SCORE.get)
