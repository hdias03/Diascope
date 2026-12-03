import unittest

from core.detectors import detect_tcp_resets


def packet(timestamp, flags, source="192.0.2.20", destination="192.0.2.10"):
    return {
        "timestamp": timestamp,
        "source_ip": source,
        "destination_ip": destination,
        "transport_protocol": "TCP",
        "tcp_flags": flags,
    }


class ResetDetectorTests(unittest.TestCase):
    def test_interleaved_replies_trigger_on_packet_22(self):
        records = []
        for index in range(30):
            records.append(packet(index / 1000, 0x02, "192.0.2.10", "192.0.2.20"))
            records.append(packet(index / 1000, 0x14))
        self.assertEqual(detect_tcp_resets(records[:20]), [])
        alert, = detect_tcp_resets(records)
        self.assertEqual(alert["packet_numbers"], list(range(2, 23, 2)))
        self.assertEqual((alert["source_ip"], alert["destination_ip"]), ("192.0.2.20", "192.0.2.10"))
        self.assertEqual(alert["packet_count"], 11)
        self.assertEqual(alert["rst_threshold"], 10)

    def test_window_includes_boundary_and_uses_original_packet_numbers(self):
        records = [packet(2, 0x14), packet(0, 0x04), packet(1, 0x04)]
        alert, = detect_tcp_resets(records, rst_threshold=1)
        self.assertEqual(alert["packet_numbers"], [2, 3])
        self.assertEqual(detect_tcp_resets(records, rst_threshold=1, window_seconds=0.99), [])

    def test_directions_protocols_and_flags_are_distinct(self):
        records = [
            packet(0, 0x04), packet(0, 0x14, "192.0.2.10", "192.0.2.20"),
            packet(0, 0x10), packet(0, None), packet(0, 0x04, destination=None),
            dict(packet(0, 0x04), transport_protocol="UDP"),
        ]
        self.assertEqual(detect_tcp_resets(records, rst_threshold=1), [])
