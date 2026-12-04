import unittest

from core.statistics import calculate_statistics


class StatisticsTests(unittest.TestCase):
    def test_empty_capture(self):
        result = calculate_statistics([])

        self.assertEqual(
            result,
            {
                "total_packets": 0,
                "total_bytes": 0,
                "duration_seconds": 0.0,
                "transport_counts": {},
                "observed_ip_count": 0,
                "traffic_timeline": {
                    "bin_edges_seconds": [], "bytes_per_bin": [], "bin_width_seconds": 0.0,
                },
            },
        )

    def test_single_packet(self):
        records = [
            {
                "timestamp": 100.5,
                "length_bytes": 60,
                "transport_protocol": "TCP",
                "source_ip": "192.0.2.10",
                "destination_ip": "192.0.2.20",
            }
        ]

        result = calculate_statistics(records)

        self.assertEqual(result["total_packets"], 1)
        self.assertEqual(result["total_bytes"], 60)
        self.assertEqual(result["duration_seconds"], 0.0)
        self.assertEqual(result["transport_counts"], {"TCP": 1})
        self.assertEqual(result["observed_ip_count"], 2)

    def test_mixed_capture(self):
        records = [
            {
                "timestamp": 12.0,
                "length_bytes": 100,
                "transport_protocol": "TCP",
                "source_ip": "192.0.2.10",
                "destination_ip": "192.0.2.20",
            },
            {
                "timestamp": 10.0,
                "length_bytes": 200,
                "transport_protocol": "UDP",
                "source_ip": "192.0.2.20",
                "destination_ip": "192.0.2.10",
            },
            {
                "timestamp": 11.0,
                "length_bytes": 50,
                "transport_protocol": None,
                "source_ip": None,
                "destination_ip": None,
            },
        ]

        result = calculate_statistics(records)

        self.assertEqual(result["total_packets"], 3)
        self.assertEqual(result["total_bytes"], 350)
        self.assertEqual(result["duration_seconds"], 2.0)
        self.assertEqual(
            result["transport_counts"],
            {"TCP": 1, "UDP": 1, "Unclassified": 1},
        )

        self.assertEqual(result["observed_ip_count"], 2)


if __name__ == "__main__":
    unittest.main()
