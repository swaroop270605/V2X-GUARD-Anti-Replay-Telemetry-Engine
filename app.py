from datetime import datetime, timezone
from threading import Lock
from unicodedata import name
from unittest import result

from flask import Flask, jsonify, render_template, request

from anti_replay import AntiReplayEngine, create_packet

app = Flask(__name__)
engine = AntiReplayEngine()

state_lock = Lock()

stats = {
"total": 0,
"accepted": 0,
"rejected": 0,
"replay_attacks": 0,
}

events = []
last_packets = {}

def record_event(packet, result):
 accepted = result.get("accepted", False)
 reason = result.get("reason", "UNKNOWN")

 vehicle_id = (
    packet.get("vehicle_id", "UNKNOWN")
    if isinstance(packet, dict)
    else "UNKNOWN"
)

 command = (
    packet.get("command", "UNKNOWN")
    if isinstance(packet, dict)
    else "UNKNOWN"
)

 event = {
    "time": datetime.now(timezone.utc).strftime("%H:%M:%S"),
    "vehicle_id": str(vehicle_id),
    "command": str(command),
    "status": "ACCEPTED" if accepted else "REJECTED",
    "reason": reason,
}

 with state_lock:
    stats["total"] += 1

    if accepted:
        stats["accepted"] += 1
    else:
        stats["rejected"] += 1

    if reason in {
        "REPLAYED_NONCE",
        "REPLAYED_SEQUENCE",
    }:
        stats["replay_attacks"] += 1

    events.append(event)

    # Keep the latest 200 events.
    del events[:-200]


def handle_packet(packet):
 result = engine.process_packet(packet)
 record_event(packet, result)

 if result["accepted"]:
    print(
        f"[VEHICLE ACTION] "
        f"{result['vehicle_id']}: {result['command']}"
    )

 return result


@app.route("/", methods=["GET"])
def dashboard():
 return render_template("index.html")

@app.route("/api/stats", methods=["GET"])
def get_stats():
 with state_lock:
    return jsonify(stats.copy())

@app.route("/api/events", methods=["GET"])
def get_events():
 with state_lock:
  return jsonify(list(events))

@app.route("/api/telemetry", methods=["POST"])
def dashboard_telemetry():
 packet = request.get_json(silent=True)

 if not isinstance(packet, dict):
    return jsonify({
        "accepted": False,
        "reason": "INVALID_JSON",
    }), 400

 result = handle_packet(packet)

 return jsonify(result), 200 if result["accepted"] else 403

@app.route("/telemetry", methods=["POST"])
def receive_telemetry():
 packet = request.get_json(silent=True)

 if not isinstance(packet, dict):
    return jsonify({
        "accepted": False,
        "reason": "INVALID_JSON",
    }), 400

 result = handle_packet(packet)

 return jsonify(result), 200 if result["accepted"] else 403

@app.route("/api/send-command", methods=["POST"])
def send_command():
 data = request.get_json(silent=True)
 if not isinstance(data, dict):
    return jsonify({
        "accepted": False,
        "reason": "INVALID_JSON",
    }), 400

 vehicle_id = data.get("vehicle_id")
 command = data.get("command")

 if not isinstance(vehicle_id, str) or not vehicle_id.strip():
    return jsonify({
        "accepted": False,
        "reason": "INVALID_VEHICLE_ID",
    }), 400

 if command not in {
    "LOCK_DOOR",
    "UNLOCK_DOOR",
    "ENGINE_STATUS",
 }:
    return jsonify({
        "accepted": False,
        "reason": "INVALID_COMMAND",
    }), 400

 with state_lock:
    previous = engine.last_sequence.get(vehicle_id, 0)
    sequence_number = previous + 1

 packet = create_packet(
    vehicle_id,
    command,
    sequence_number,
)

 result = handle_packet(packet)

 if result["accepted"]:
    with state_lock:
        last_packets[vehicle_id] = packet

 return jsonify({
    **result,
    "packet": packet,
}), 200 if result["accepted"] else 403

@app.route("/api/replay", methods=["POST"])
def replay_packet():
 data = request.get_json(silent=True)
 if not isinstance(data, dict):
    return jsonify({
        "accepted": False,
        "reason": "INVALID_JSON",
    }), 400

 vehicle_id = data.get("vehicle_id")

 with state_lock:
    packet = last_packets.get(vehicle_id)

 if packet is None:
    return jsonify({
        "accepted": False,
        "reason": "NO_PREVIOUS_PACKET",
    }), 400

# Send the exact same packet again.
 result = handle_packet(packet)

 return jsonify(result), 200 if result["accepted"] else 403


import os

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )