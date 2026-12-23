import json

import pytest

from src.cli import build_parser, exit_code, main
from src.scanner import ThreatScanner


@pytest.fixture(autouse=True)
def isolate_threat_feed(monkeypatch, tmp_path):
    def create_scanner(**kwargs):
        return ThreatScanner(
            cache_path=tmp_path / "feed.txt",
            **kwargs,
        )

    monkeypatch.setattr("src.cli.ThreatScanner", create_scanner)


@pytest.fixture
def clean_log(tmp_path):
    file = tmp_path / "clean.log"

    file.write_text(
        json.dumps(
            {
                "ip": "192.0.2.10",
                "path": "/home",
                "status": 200,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    return file


@pytest.fixture
def suspicious_log(tmp_path):
    file = tmp_path / "suspicious.log"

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

    return file


def test_parser_defaults():
    args = build_parser().parse_args(["sample.log"])

    assert args.logfile == "sample.log"
    assert args.format == "json"
    assert args.output == "reports"
    assert args.offline is False
    assert args.no_db is False
    assert args.quiet is False
    assert args.fail_on == "none"
    assert args.rules is None


def test_parser_custom_arguments():
    args = build_parser().parse_args(
        [
            "sample.log",
            "--offline",
            "--format",
            "all",
            "--no-db",
            "--quiet",
            "--fail-on",
            "high",
        ]
    )

    assert args.offline is True
    assert args.format == "all"
    assert args.no_db is True
    assert args.quiet is True
    assert args.fail_on == "high"


def test_version(capsys):
    with pytest.raises(SystemExit) as error:
        main(["--version"])

    assert error.value.code == 0
    assert "ThreatLog 2.0.0" in capsys.readouterr().out


def test_help(capsys):
    with pytest.raises(SystemExit) as error:
        main(["--help"])

    assert error.value.code == 0
    assert "usage" in capsys.readouterr().out.lower()


def test_invalid_format():
    with pytest.raises(SystemExit) as error:
        build_parser().parse_args(
            [
                "sample.log",
                "--format",
                "invalid",
            ]
        )

    assert error.value.code == 2


def test_clean_scan(clean_log, tmp_path):
    output = tmp_path / "reports"

    result = main(
        [
            str(clean_log),
            "--offline",
            "--no-db",
            "--output",
            str(output),
        ]
    )

    assert result == 0
    assert len(list(output.glob("*.json"))) == 1


def test_suspicious_scan(suspicious_log, tmp_path):
    output = tmp_path / "reports"

    result = main(
        [
            str(suspicious_log),
            "--offline",
            "--no-db",
            "--format",
            "all",
            "--output",
            str(output),
        ]
    )

    assert result == 0

    assert {file.suffix for file in output.iterdir()} == {
        ".json",
        ".csv",
        ".html",
    }


def test_quiet_mode(clean_log, tmp_path, capsys):
    result = main(
        [
            str(clean_log),
            "--offline",
            "--no-db",
            "--quiet",
            "--output",
            str(tmp_path / "reports"),
        ]
    )

    assert result == 0
    assert capsys.readouterr().out == ""


def test_medium_security_gate(suspicious_log, tmp_path):
    result = main(
        [
            str(suspicious_log),
            "--offline",
            "--no-db",
            "--quiet",
            "--fail-on",
            "medium",
            "--output",
            str(tmp_path / "reports"),
        ]
    )

    assert result == 1


def test_high_security_gate(suspicious_log, tmp_path):
    result = main(
        [
            str(suspicious_log),
            "--offline",
            "--no-db",
            "--quiet",
            "--fail-on",
            "high",
            "--output",
            str(tmp_path / "reports"),
        ]
    )

    assert result == 0


def test_missing_file(tmp_path, capsys):
    result = main(
        [
            str(tmp_path / "missing.log"),
            "--offline",
            "--no-db",
            "--quiet",
        ]
    )

    assert result == 2
    assert "Error:" in capsys.readouterr().err


def test_invalid_log(tmp_path, capsys):
    file = tmp_path / "invalid.log"
    file.write_text("invalid log entry\n", encoding="utf-8")

    result = main(
        [
            str(file),
            "--offline",
            "--no-db",
            "--quiet",
            "--output",
            str(tmp_path / "reports"),
        ]
    )

    assert result == 2
    assert "no valid log entries" in capsys.readouterr().err


def test_keyboard_interrupt(monkeypatch, capsys):
    def interrupt_scan(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(
        ThreatScanner,
        "scan",
        interrupt_scan,
    )

    result = main(
        [
            "sample.log",
            "--offline",
            "--no-db",
            "--quiet",
        ]
    )

    assert result == 130
    assert "Scan cancelled." in capsys.readouterr().err


@pytest.mark.parametrize(
    ("severity", "threshold", "expected"),
    [
        ("LOW", "none", 0),
        ("LOW", "low", 1),
        ("LOW", "medium", 0),
        ("MEDIUM", "medium", 1),
        ("MEDIUM", "high", 0),
        ("HIGH", "high", 1),
        ("HIGH", "low", 1),
        ("NONE", "low", 0),
    ],
)
def test_exit_code(severity, threshold, expected):
    report = {
        "incidents": [
            {"severity": severity},
        ],
    }

    assert exit_code(report, threshold) == expected


def test_exit_code_no_incidents():
    report = {"incidents": []}

    assert exit_code(report, "high") == 0
