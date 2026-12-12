"""Hardened anti-replay engine for the V2X GUARD academic demonstration.

This is a simulated telemetry security component, not a production vehicle-control
system. Replay state is held in process memory; use a shared persistent store for
multi-worker or restart-safe deployments.
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

KEY_FILE = Path(__file__).resolve().parent / ".demo_secret_key"
TIMESTAMP_WINDOW_US = 5_000_000  # +/- 5 seconds
MAX_VEHICLE_ID_LENGTH = 64
MAX_TRACKED_VEHICLES = 10_000
NONCE_PATTERN = re.compile(r"[0-9a-f]{32}\Z")
TAG_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
VEHICLE_ID_PATTERN = re.compile(r"[A-Za-z0-9_.:-]+\Z")

ALLOWED_COMMANDS = frozenset({"LOCK_DOOR", "UNLOCK_DOOR", "ENGINE_STATUS"})
REQUIRED_FIELDS = frozenset({
    "vehicle_id", "command", "timestamp_us", "sequence_number", "nonce", "auth_tag"
})


def load_secret_key():
    """Load the 32-byte HMAC key, creating it with owner-only permissions if absent."""
    try:
        fd = os.open(
            str(KEY_FILE),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    except FileExistsError:
        key = KEY_FILE.read_bytes()
    else:
        key = secrets.token_bytes(32)
        with os.fdopen(fd, "wb") as key_file:
            key_file.write(key)
    if len(key) != 32:
        raise RuntimeError("Invalid secret key file: expected exactly 32 bytes")
    return key


SECRET_KEY = load_secret_key()


def canonical_json(data):
    """Serialize packet fields deterministically for HMAC calculation."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def create_packet(vehicle_id, command, sequence_number):
    """Create an HMAC-authenticated packet for local simulation/testing."""
    packet = {
        "vehicle_id": vehicle_id,
        "command": command,
        "timestamp_us": time.time_ns() // 1000,
        "sequence_number": sequence_number,
        "nonce": secrets.token_hex(16),
    }
    packet["auth_tag"] = hmac.new(SECRET_KEY, canonical_json(packet), hashlib.sha256).hexdigest()
    return packet


class AntiReplayEngine:
    """Validate authenticated packets and reject stale or duplicated transmissions."""

    def __init__(self):
        self.last_sequence = {}
        # nonce -> last microsecond at which its original packet could still be fresh
        self.used_nonces = {}
        self.lock = threading.Lock()

    def verify_authentication(self, packet):
        """Return True only when the packet's HMAC-SHA-256 tag is valid."""
        if not isinstance(packet, dict):
            return False
        tag = packet.get("auth_tag")
        if not isinstance(tag, str) or not TAG_PATTERN.fullmatch(tag):
            return False
        unsigned_packet = {key: value for key, value in packet.items() if key != "auth_tag"}
        try:
            expected_tag = hmac.new(SECRET_KEY, canonical_json(unsigned_packet), hashlib.sha256).hexdigest()
        except (TypeError, ValueError, UnicodeError, RecursionError):
            return False
        return hmac.compare_digest(expected_tag, tag)

    def process_packet(self, packet):
        """Authenticate and validate a packet; update anti-replay state atomically."""
        if not isinstance(packet, dict) or set(packet.keys()) != REQUIRED_FIELDS:
            return self.reject("INVALID_PACKET_FORMAT")

        if not self.verify_authentication(packet):
            return self.reject("INVALID_AUTHENTICATION")

        vehicle_id = packet["vehicle_id"]
        command = packet["command"]
        timestamp = packet["timestamp_us"]
        sequence = packet["sequence_number"]
        nonce = packet["nonce"]

        if (
            not isinstance(vehicle_id, str)
            or not vehicle_id
            or len(vehicle_id) > MAX_VEHICLE_ID_LENGTH
            or not VEHICLE_ID_PATTERN.fullmatch(vehicle_id)
        ):
            return self.reject("INVALID_VEHICLE_ID")
        if not isinstance(command, str) or command not in ALLOWED_COMMANDS:
            return self.reject("INVALID_COMMAND")
        if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
            return self.reject("INVALID_TIMESTAMP")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            return self.reject("INVALID_SEQUENCE_NUMBER")
        if not isinstance(nonce, str) or not NONCE_PATTERN.fullmatch(nonce):
            return self.reject("INVALID_NONCE")

        current_time = time.time_ns() // 1000
        if abs(current_time - timestamp) > TIMESTAMP_WINDOW_US:
            return self.reject("TIMESTAMP_OUTSIDE_WINDOW")

        # The lock protects nonce cleanup, duplicate checks, and sequence updates as one operation.
        with self.lock:
            expired = [value for value, expiry in self.used_nonces.items() if expiry < current_time]
            for value in expired:
                del self.used_nonces[value]

            if nonce in self.used_nonces:
                return self.reject("REPLAYED_NONCE")

            last_sequence = self.last_sequence.get(vehicle_id, 0)
            if sequence <= last_sequence:
                return self.reject("REPLAYED_SEQUENCE")

            if vehicle_id not in self.last_sequence and len(self.last_sequence) >= MAX_TRACKED_VEHICLES:
                return self.reject("TRACKING_CAPACITY_REACHED")

            self.used_nonces[nonce] = max(current_time, timestamp) + TIMESTAMP_WINDOW_US
            self.last_sequence[vehicle_id] = sequence

        print(f"[ACCEPTED] Vehicle: {vehicle_id}, Command: {command}")
        return {
            "accepted": True,
            "reason": "VALID_PACKET",
            "vehicle_id": vehicle_id,
            "command": command,
        }

    @staticmethod
    def reject(reason):
        print(f"[REJECTED] {reason}")
        return {"accepted": False, "reason": reason}


def main():
    """Run a small manual smoke test."""
    engine = AntiReplayEngine()
    packet = create_packet("V001", "LOCK_DOOR", 1)
    print("TEST 1 — valid packet:", engine.process_packet(packet))
    print("TEST 2 — replay same packet:", engine.process_packet(packet))

    tampered = create_packet("V001", "UNLOCK_DOOR", 2)
    tampered["command"] = "LOCK_DOOR"
    print("TEST 3 — tampered command:", engine.process_packet(tampered))


if __name__ == "__main__":
    main()
