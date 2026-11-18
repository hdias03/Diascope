# Usa o framework nativo de testes do Python.
import unittest

from core.statistics import calculate_statistics


# Verifica as estatísticas com entradas pequenas e resultados conhecidos.
class StatisticsTests(unittest.TestCase):
    # Uma entrada vazia deve produzir zeros, sem erros ou valores indefinidos.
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

    # Uma captura com um único pacote tem duração zero.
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

    # Verifica agregação, timestamps fora de ordem e campos ausentes.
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

        # Os mesmos dois IPs aparecem nos dois sentidos e não são duplicados.
        self.assertEqual(result["observed_ip_count"], 2)


# Permite executar este módulo de testes diretamente.
if __name__ == "__main__":
    unittest.main()
