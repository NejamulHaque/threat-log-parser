import csv
import json

import pytest

from src.reporter import ReportGenerator
from src.scanner import ThreatScanner


@pytest.fixture
def report(tmp_path):
    file = tmp_path / "sample.log"

    file.write_text(
        json.dumps(
            {
                "ip": "192.0.2.20",
                "path": "/.env",
                "status": 404,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    scanner = ThreatScanner(
        offline=True,
        save_database=False,
        cache_path=tmp_path / "feed.txt",
    )

    return scanner.scan(file)


@pytest.fixture
def reporter(tmp_path):
    return ReportGenerator(tmp_path / "reports")


def test_json_report(reporter, report):
    file = reporter.generate_json(report)

    assert file.exists()

    data = json.loads(file.read_text())

    assert data["statistics"]["total_incidents"] == 1


def test_csv_report(reporter, report):
    file = reporter.generate_csv(report)

    assert file.exists()

    with file.open(newline="") as handle:
        rows = list(csv.reader(handle))

    assert len(rows) == 2
    assert "192.0.2.20" in rows[1]


def test_html_report(reporter, report):
    file = reporter.generate_html(report)

    assert file.exists()
    assert "192.0.2.20" in file.read_text()


def test_all_formats(reporter, report):
    files = reporter.generate(report, "all")

    assert len(files) == 3

    assert {file.suffix for file in files} == {
        ".json",
        ".csv",
        ".html",
    }


def test_invalid_format(reporter, report):
    with pytest.raises(ValueError):
        reporter.generate(report, "invalid")


@pytest.mark.parametrize(
    "value",
    [
        "=1+1",
        "+1+1",
        "-1+1",
        "@SUM(A1)",
    ],
)
def test_csv_formula_protection(reporter, value):
    result = reporter.safe_csv(value)

    assert result.startswith("'")


def test_normal_csv_value(reporter):
    assert reporter.safe_csv("normal") == "normal"


def test_html_escape(reporter, report):
    report["metadata"]["filename"] = "<script>alert(1)</script>"

    file = reporter.generate_html(report)
    content = file.read_text()

    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;" in content
