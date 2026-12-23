from src.detector import ThreatDetector
from src.parser import LogEntry


def make_entry(path, agent="Mozilla/5.0"):

    return LogEntry(
        line_number=1,
        ip="192.0.2.10",
        timestamp="",
        method="GET",
        path=path,
        status=200,
        user_agent=agent,
    )


def test_normal_request():

    detector = ThreatDetector()

    assert detector.detect(make_entry("/home")) == []


def test_normal_update_page():

    detector = ThreatDetector()

    assert detector.detect(make_entry("/update")) == []


def test_normal_curl_request():

    detector = ThreatDetector()

    entry = make_entry("/home", "curl/8.0")

    assert detector.detect(entry) == []


def test_xss_indicator():

    detector = ThreatDetector()

    findings = detector.detect(make_entry("/?q=<script>"))

    assert any(item["rule_id"] == "XSS001" for item in findings)


def test_sensitive_file_indicator():

    detector = ThreatDetector()

    findings = detector.detect(make_entry("/.env"))

    assert any(item["rule_id"] == "CFG001" for item in findings)
