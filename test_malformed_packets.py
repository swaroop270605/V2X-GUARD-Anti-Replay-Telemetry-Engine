
import copy
import hashlib
import hmac

import pytest

from anti_replay import (
    AntiReplayEngine,
    SECRET_KEY,
    canonical_json,
    create_packet,
)


def resign(packet):
    """Recalculate the HMAC after modifying a packet."""
    packet = copy.deepcopy(packet)
    packet.pop("auth_tag", None)

    packet["auth_tag"] = hmac.new(
        SECRET_KEY,
        canonical_json(packet),
        hashlib.sha256,
    ).hexdigest()

    return packet


@pytest.fixture
def engine():
    return AntiReplayEngine()


def test_empty_packet_rejected(engine):
    result = engine.process_packet({})
    assert result["accepted"] is False


def test_missing_nonce_rejected(engine):
    packet = create_packet("V001", "LOCK_DOOR", 1)
    packet.pop("nonce")
    result = engine.process_packet(resign(packet))

    assert result["accepted"] is False


def test_invalid_timestamp_rejected(engine):
    packet = create_packet("V001", "LOCK_DOOR", 1)
    packet["timestamp_us"] = "invalid"
    result = engine.process_packet(resign(packet))

    assert result["accepted"] is False


def test_invalid_sequence_rejected(engine):
    packet = create_packet("V001", "LOCK_DOOR", 1)
    packet["sequence_number"] = 0
    result = engine.process_packet(resign(packet))

    assert result["accepted"] is False


def test_malformed_nonce_rejected(engine):
    packet = create_packet("V001", "LOCK_DOOR", 1)
    packet["nonce"] = "bad"
    result = engine.process_packet(resign(packet))

    assert result["accepted"] is False


def test_unexpected_field_rejected(engine):
    packet = create_packet("V001", "LOCK_DOOR", 1)
    packet["unexpected_field"] = "unexpected"
    result = engine.process_packet(resign(packet))

    assert result["accepted"] is False


def test_non_dictionary_packet_rejected(engine):
    for packet in [None, [], "invalid", 123]:
        result = engine.process_packet(packet)
        assert result["accepted"] is False

