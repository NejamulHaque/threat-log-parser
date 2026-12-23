from src.correlation import IncidentCorrelator


def make_incident(ip, attack_type):
    return {
        "ip": ip,
        "findings": [{"attack_type": attack_type}],
        "known_malicious": False,
    }


def test_empty_incidents():
    engine = IncidentCorrelator()

    assert engine.correlate([]) == []


def test_repeated_activity():
    engine = IncidentCorrelator(threshold=3)

    incidents = [
        make_incident("192.0.2.10", "SQL Injection"),
        make_incident("192.0.2.10", "XSS"),
        make_incident("192.0.2.10", "Path Traversal"),
    ]

    results = engine.correlate(incidents)

    assert len(results) == 1
    assert results[0]["incident_count"] == 3
    assert results[0]["repeated_activity"] is True
    assert results[0]["risk_level"] == "CRITICAL"


def test_risk_score_limit():
    engine = IncidentCorrelator()

    incidents = [make_incident("192.0.2.10", "XSS") for _ in range(20)]

    results = engine.correlate(incidents)

    assert results[0]["risk_score"] == 100


def test_multiple_ips():
    engine = IncidentCorrelator()

    incidents = [
        make_incident("192.0.2.10", "XSS"),
        make_incident("192.0.2.20", "SQL Injection"),
    ]

    assert len(engine.correlate(incidents)) == 2
