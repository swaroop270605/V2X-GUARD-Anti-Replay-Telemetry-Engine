
from concurrent.futures import ThreadPoolExecutor
from anti_replay import AntiReplayEngine, create_packet


def test_concurrent_replay_protection():
    engine = AntiReplayEngine()

    # Create one valid packet.
    packet = create_packet(
        vehicle_id="V001",
        command="LOCK_DOOR",
        sequence_number=1,
    )

    # Submit the same packet 20 times concurrently.
    with ThreadPoolExecutor(max_workers=20) as executor:
        results = list(
            executor.map(
                lambda _: engine.process_packet(packet),
                range(20),
            )
        )

    accepted = sum(
        result["accepted"] for result in results
    )

    rejected = len(results) - accepted

    print(f"\nTotal submissions: {len(results)}")
    print(f"Accepted packets: {accepted}")
    print(f"Rejected packets: {rejected}")

    assert accepted == 1, (
        f"Expected 1 accepted packet, got {accepted}"
    )

    assert rejected == 19, (
        f"Expected 19 rejected packets, got {rejected}"
    )

    assert all(
        result["reason"] == "REPLAYED_NONCE"
        for result in results
        if not result["accepted"]
    )


if __name__ == "__main__":
    test_concurrent_replay_protection()
    print("\nPASS: Concurrent replay protection verified!")
