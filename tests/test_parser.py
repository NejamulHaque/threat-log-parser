from src.parser import LogParser


def test_valid_ipv4():

    parser = LogParser()

    assert parser.validate_ip("192.0.2.10") == "192.0.2.10"


def test_invalid_ip():

    parser = LogParser()

    assert parser.validate_ip("999.999.999.999") is None


def test_ipv6():

    parser = LogParser()

    assert parser.validate_ip("2001:db8::1") is not None


def test_invalid_log():

    parser = LogParser()

    assert parser.parse("invalid log") is None


def test_json_log():

    parser = LogParser()

    line = '{"ip":"192.0.2.10","path":"/home","status":200}'

    entry = parser.parse(line)

    assert entry.ip == "192.0.2.10"
    assert entry.status == 200
