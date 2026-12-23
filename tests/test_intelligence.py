from src.intelligence import ThreatIntelligence


def test_feed_parsing():
    engine = ThreatIntelligence(offline=True)

    content = """
    # Synthetic threat feed
    192.0.2.10
    2001:db8::1
    invalid-ip
    """

    addresses = engine.parse_feed(content)

    assert "192.0.2.10" in addresses
    assert "2001:db8::1" in addresses
    assert len(addresses) == 2


def test_offline_cache(tmp_path):
    cache = tmp_path / "feed.txt"

    cache.write_text(
        "192.0.2.10\n",
        encoding="utf-8",
    )

    engine = ThreatIntelligence(
        cache_path=cache,
        offline=True,
    )

    assert engine.load() == 1
    assert engine.source == "cache"

    result = engine.check_ip("192.0.2.10")

    assert result["known_malicious"] is True


def test_unknown_reputation(tmp_path):
    engine = ThreatIntelligence(
        cache_path=tmp_path / "missing.txt",
        offline=True,
    )

    engine.load()

    result = engine.check_ip("192.0.2.10")

    assert result["reputation"] == "UNKNOWN"


def test_invalid_ip():
    engine = ThreatIntelligence(offline=True)

    result = engine.check_ip("999.999.999.999")

    assert result["reputation"] == "INVALID"


def test_not_listed(tmp_path):
    cache = tmp_path / "feed.txt"

    cache.write_text(
        "192.0.2.10\n",
        encoding="utf-8",
    )

    engine = ThreatIntelligence(
        cache_path=cache,
        offline=True,
    )

    engine.load()

    result = engine.check_ip("192.0.2.20")

    assert result["reputation"] == "NOT_LISTED"
