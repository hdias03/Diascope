import unittest
from copy import deepcopy

from core.statistics import calculate_traffic_rankings


# Cria registos completos e permite adaptar campos para cada cenário.
def make_packet(**overrides):
    packet = {
        "timestamp": 0.0,
        "length_bytes": 60,
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "transport_protocol": "TCP",
        "source_port": 50000,
        "destination_port": 80,
        "tcp_flags": 2,
    }

    packet.update(overrides)
    return packet


class TrafficRankingsTests(unittest.TestCase):
    # Uma captura vazia produz rankings vazios.
    def test_empty_capture(self):
        self.assertEqual(
            calculate_traffic_rankings([]),
            {
                "top_sources": [],
                "top_destinations": [],
                "top_destination_ports": [],
            },
        )

    # Soma os bytes por origem e não conta o destino como emissor.
    def test_sources_are_ranked_by_bytes(self):
        packets = [
            make_packet(length_bytes=100),
            make_packet(
                source_ip="192.0.2.30",
                length_bytes=500,
            ),
            make_packet(length_bytes=200),
            make_packet(source_ip=None, length_bytes=1000),
        ]
        original_packets = deepcopy(packets)

        result = calculate_traffic_rankings(packets)

        self.assertEqual(
            result["top_sources"],
            [
                {
                    "source_ip": "192.0.2.30",
                    "packet_count": 1,
                    "total_bytes": 500,
                },
                {
                    "source_ip": "192.0.2.10",
                    "packet_count": 2,
                    "total_bytes": 300,
                },
            ],
        )

        # A análise não deve modificar os dados originais.
        self.assertEqual(result["top_destinations"], [
            {"destination_ip": "192.0.2.20", "packet_count": 4, "total_bytes": 1800},
        ])
        self.assertEqual(packets, original_packets)

    # Distingue TCP de UDP, inclui a porta zero e ignora campos indisponíveis.
    def test_ports_are_ranked_by_protocol_and_count(self):
        packets = [
            make_packet(),
            make_packet(),
            make_packet(transport_protocol="UDP", tcp_flags=None),
            make_packet(destination_port=0),
            make_packet(destination_port=None),
            make_packet(transport_protocol=None, tcp_flags=None),
        ]

        result = calculate_traffic_rankings(packets)

        self.assertEqual(
            result["top_destination_ports"],
            [
                {
                    "transport_protocol": "TCP",
                    "destination_port": 80,
                    "packet_count": 2,
                },
                {
                    "transport_protocol": "TCP",
                    "destination_port": 0,
                    "packet_count": 1,
                },
                {
                    "transport_protocol": "UDP",
                    "destination_port": 80,
                    "packet_count": 1,
                },
            ],
        )

    # Limita os resultados depois de ordenar, com desempates previsíveis.
    def test_limit_and_tie_order(self):
        packets = [
            make_packet(
                source_ip="192.0.2.30",
                destination_port=82,
            ),
            make_packet(
                source_ip="192.0.2.10",
                destination_port=80,
            ),
            make_packet(
                source_ip="192.0.2.20",
                destination_port=81,
            ),
        ]

        result = calculate_traffic_rankings(packets, limit=2)

        self.assertEqual(
            [row["source_ip"] for row in result["top_sources"]],
            ["192.0.2.10", "192.0.2.20"],
        )
        self.assertEqual(
            [
                row["destination_port"]
                for row in result["top_destination_ports"]
            ],
            [80, 81],
        )

        # O limite predefinido é cinco.
        more_packets = [
            make_packet(
                source_ip=f"192.0.2.{index}",
                destination_port=index,
            )
            for index in range(1, 7)
        ]
        default_result = calculate_traffic_rankings(more_packets)

        self.assertEqual(len(default_result["top_sources"]), 5)
        self.assertEqual(
            len(default_result["top_destination_ports"]),
            5,
        )

    # Uma captura com pacotes pode não ter IPs ou portas para classificar.
    def test_unavailable_fields_produce_empty_rankings(self):
        packets = [
            make_packet(
                source_ip=None,
                destination_ip=None,
                transport_protocol=None,
                source_port=None,
                destination_port=None,
                tcp_flags=None,
            )
        ]

        self.assertEqual(
            calculate_traffic_rankings(packets),
            {
                "top_sources": [],
                "top_destinations": [],
                "top_destination_ports": [],
            },
        )

    # Rejeita limites que não permitiriam apresentar resultados.
    def test_invalid_limit(self):
        for limit in (0, -1):
            with self.subTest(limit=limit):
                with self.assertRaises(ValueError):
                    calculate_traffic_rankings([], limit=limit)


if __name__ == "__main__":
    unittest.main()
