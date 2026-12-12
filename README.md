# V2X GUARD — Anti-Replay Telemetry Engine

Academic demonstration of an anti-replay verification layer and Flask dashboard for simulated Vehicle-to-Everything (V2X) telemetry commands (`LOCK_DOOR`, `UNLOCK_DOOR`, `ENGINE_STATUS`).

> **Disclaimer:** Simulated telemetry security demo for academic/testing use only. Replay and sequence state are stored in process memory; use a shared persistent store (such as Redis or a database) for multi-worker or restart-safe deployments.

## Features

- **HMAC-SHA-256 Packet Authentication:** Verifies canonical JSON payloads using a 32-byte secret key (`.demo_secret_key`) and constant-time comparison (`hmac.compare_digest`).
- **Replay & Stale Packet Protection:**
  - Enforces a `±5` second (`5,000,000` µs) timestamp window.
  - Tracks used nonces until expiration (`REPLAYED_NONCE`).
  - Enforces strictly increasing per-vehicle sequence numbers (`REPLAYED_SEQUENCE`).
- **Flask Web Dashboard & API:**
  - `GET /` — Telemetry dashboard (`templates/index.html`).
  - `GET /api/stats` — Total, accepted, rejected, and replay-attack counters.
  - `GET /api/events` — Recent packet validation event log (up to 200 events).
  - `POST /telemetry` & `POST /api/telemetry` — Submit a signed telemetry packet for validation.
  - `POST /api/send-command` — Generate, sign, and process a command packet for a `vehicle_id`.
  - `POST /api/replay` — Replay the last accepted packet for a `vehicle_id` to test anti-replay blocking.

## Project Structure

- `anti_replay.py` — Core `AntiReplayEngine`, canonical JSON serializer, key loader, and packet helper (`create_packet`).
- `app.py` — Flask server, telemetry endpoints, event/stat tracking, and dashboard route.
- `client.py` — Local test script sending an original packet followed by a replay attempt to `http://127.0.0.1:5000/telemetry`.
- `.gitignore` — Excludes virtual environments, caches, and local key files.

## Setup & Usage (Windows PowerShell)

1. **Create and activate a virtual environment, then install dependencies:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install flask requests
