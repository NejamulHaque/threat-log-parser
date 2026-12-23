from collections import defaultdict


class IncidentCorrelator:
    def __init__(self, threshold=3):
        if threshold < 1:
            raise ValueError("Threshold must be positive")

        self.threshold = threshold

    def correlate(self, incidents):
        grouped = defaultdict(list)

        for incident in incidents:
            grouped[incident["ip"]].append(incident)

        results = []

        for ip, events in grouped.items():
            attack_types = set()

            for event in events:
                for finding in event.get("findings", []):
                    attack_types.add(finding["attack_type"])

            count = len(events)

            flagged = any(event.get("known_malicious", False) for event in events)

            risk_score = min(
                100,
                count * 10 + len(attack_types) * 15 + (30 if flagged else 0),
            )

            if risk_score >= 75:
                risk_level = "CRITICAL"

            elif risk_score >= 50:
                risk_level = "HIGH"

            elif risk_score >= 25:
                risk_level = "MEDIUM"

            else:
                risk_level = "LOW"

            results.append(
                {
                    "ip": ip,
                    "incident_count": count,
                    "attack_types": sorted(attack_types),
                    "known_malicious": flagged,
                    "repeated_activity": count >= self.threshold,
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                }
            )

        return sorted(
            results,
            key=lambda item: item["risk_score"],
            reverse=True,
        )
