import copy
import unittest

from core.statistics import calculate_traffic_timeline


class TrafficTimelineTests(unittest.TestCase):
    def test_empty_and_zero_duration_captures(self):
        self.assertEqual(calculate_traffic_timeline([])["bytes_per_bin"], [])
        result = calculate_traffic_timeline([
            {"timestamp": 12.5, "length_bytes": 60},
            {"timestamp": 12.5, "length_bytes": 40},
        ])
        self.assertEqual(result["bin_edges_seconds"], [0.0, 1.0])
        self.assertEqual(result["bytes_per_bin"], [100])

    # Valida fronteiras, intervalos vazios e ordem original dos registos.
    def test_unsorted_packets_boundaries_and_gaps(self):
        records = [
            {"timestamp": 104.0, "length_bytes": 40},
            {"timestamp": 100.0, "length_bytes": 10},
            {"timestamp": 101.0, "length_bytes": 20},
            {"timestamp": 100.5, "length_bytes": 30},
        ]
        original = copy.deepcopy(records)
        result = calculate_traffic_timeline(records)
        self.assertEqual(result["bin_edges_seconds"], [0, 1, 2, 3, 4])
        self.assertEqual(result["bytes_per_bin"], [40, 20, 0, 40])
        self.assertEqual(records, original)

    def test_short_capture_keeps_all_bytes_in_one_interval(self):
        result = calculate_traffic_timeline([
            {"timestamp": 100.0, "length_bytes": 314},
            {"timestamp": 100.07, "length_bytes": 342},
        ])
        self.assertEqual(result["bytes_per_bin"], [656])
        self.assertEqual(result["bin_width_seconds"], 1.0)

    # Um intervalo muito longo não deve gerar milhões de pontos ou perder o último pacote.
    def test_long_capture_is_bounded_and_preserves_total(self):
        result = calculate_traffic_timeline([
            {"timestamp": 0.0, "length_bytes": 60},
            {"timestamp": 1_000_000_000.0, "length_bytes": 120},
        ])
        self.assertEqual(len(result["bytes_per_bin"]), 120)
        self.assertEqual(len(result["bin_edges_seconds"]), 121)
        self.assertEqual(sum(result["bytes_per_bin"]), 180)
        self.assertEqual(result["bytes_per_bin"][0], 60)
        self.assertEqual(result["bytes_per_bin"][-1], 120)


if __name__ == "__main__":
    unittest.main()
