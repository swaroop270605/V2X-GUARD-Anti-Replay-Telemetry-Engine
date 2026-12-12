import requests
from anti_replay import create_packet

SERVER_URL = "http://127.0.0.1:5000/telemetry"

def send_packet(packet, test_name):
 print(f"\n--- {test_name} ---")
 try:
    response = requests.post(
        SERVER_URL,
        json=packet,
        timeout=5
    )

    print("HTTP Status:", response.status_code)
    print("Server Response:", response.json())

 except requests.RequestException as error:
    print("Connection error:", error)

if __name__ == "__main__":
    # Generate one legitimate telemetry packet.
    packet = create_packet(
        vehicle_id="V002",
        command="LOCK_DOOR",
        sequence_number=1
    )
# First transmission: should be accepted.
send_packet(packet, "TEST 1: Original packet")

# Replay the exact same packet.
send_packet(packet, "TEST 2: Replayed packet")

