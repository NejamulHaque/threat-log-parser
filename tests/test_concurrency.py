import pytest

from src.security.concurrency import ScanGate


def test_scan_slot_available():

    gate = ScanGate(1)

    with gate.acquire() as acquired:
        assert acquired is True


def test_concurrent_scan_rejected():

    gate = ScanGate(1)

    with gate.acquire() as first:
        assert first is True

        with gate.acquire() as second:
            assert second is False


def test_slot_released():

    gate = ScanGate(1)

    with gate.acquire() as acquired:
        assert acquired is True

    with gate.acquire() as acquired:
        assert acquired is True


def test_slot_released_after_exception():

    gate = ScanGate(1)

    with pytest.raises(RuntimeError), gate.acquire() as acquired:
        assert acquired is True

        raise RuntimeError("Synthetic failure")

    with gate.acquire() as acquired:
        assert acquired is True


def test_multiple_slots():

    gate = ScanGate(2)

    with gate.acquire() as first, gate.acquire() as second, gate.acquire() as third:
        assert first is True
        assert second is True
        assert third is False


@pytest.mark.parametrize("limit", [0, -1])
def test_invalid_limit(limit):

    with pytest.raises(ValueError):
        ScanGate(limit)
