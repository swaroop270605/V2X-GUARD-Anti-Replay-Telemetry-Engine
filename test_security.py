
import pytest
from anti_replay import (
    AntiReplayEngine,
    create_packet,
    TIMESTAMP_WINDOW_US,
    SECRET_KEY,
    canonical_json,
)
import hmac
import hashlib


@pytest.fixture
def engine():
    return AntiReplayEngine()


def test_valid_packet_accepted(engine):
    packet = create_packet("V001", "LOCK_DOOR", 1)
    result = engine.process_packet(packet)

    assert result["accepted"] is True
    assert result["reason"] == "VALID_PACKET"


def test_replayed_packet_rejected(engine):
    packet = create_packet("V001", "LOCK_DOOR", 1)

    first = engine.process_packet(packet)
    second = engine.process_packet(packet)

    assert first["accepted"] is True
    assert second["accepted"] is False
    assert second["reason"] == "REPLAYED_NONCE"


def test_tampered_command_rejected(engine):
    packet = create_packet("V001", "LOCK_DOOR", 1)
    packet["command"] = "UNLOCK_DOOR"

    result = engine.process_packet(packet)

    assert result["accepted"] is False
    assert result["reason"] == "INVALID_AUTHENTICATION"


def test_expired_timestamp_rejected(engine):
    packet = create_packet("V001", "LOCK_DOOR", 1)
    packet["timestamp_us"] -= TIMESTAMP_WINDOW_US + 1

    packet.pop("auth_tag")
    packet["auth_tag"] = hmac.new(
        SECRET_KEY,
        canonical_json(packet),
        hashlib.sha256,
    ).hexdigest()

    result = engine.process_packet(packet)

    assert result["accepted"] is False
    assert result["reason"] == "TIMESTAMP_OUTSIDE_WINDOW"


def test_old_sequence_rejected(engine):
    first = create_packet("V001", "LOCK_DOOR", 2)
    second = create_packet("V001", "LOCK_DOOR", 1)

    assert engine.process_packet(first)["accepted"] is True

    result = engine.process_packet(second)

    assert result["accepted"] is False
    assert result["reason"] == "REPLAYED_SEQUENCE"


def test_invalid_command_rejected(engine):
    packet = create_packet("V001", "LOCK_DOOR", 1)
    packet["command"] = "DELETE_VEHICLE"

    result = engine.process_packet(packet)

    assert result["accepted"] is False
    assert result["reason"] == "INVALID_AUTHENTICATION"

