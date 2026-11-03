import unittest

from core.detectors import detect_syn_activity


# Cria um registo SYN e permite alterar campos em cada teste.
def make_syn_packet(timestamp, **overrides):
    packet = {
        "timestamp": timestamp,
        "length_bytes": 54,
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "transport_protocol": "TCP",
        "source_port": 50000,
        "destination_port": 80,
        "tcp_flags": 2,
    }

    packet.update(overrides)
    return packet


class SynActivityTests(unittest.TestCase):
    # Uma captura vazia não gera alertas.
    def test_empty_capture(self):
        self.assertEqual(detect_syn_activity([]), [])

    # O limite é ultrapassado no pacote 101, mesmo usando sempre a porta 80.
    def test_threshold_and_evidence(self):
        packets = [
            make_syn_packet(index / 100)
            for index in range(101)
        ]

        self.assertEqual(
            detect_syn_activity(packets[:100]),
            [],
        )

        alerts = detect_syn_activity(packets)

        self.assertEqual(len(alerts), 1)
        alert = alerts[0]

        self.assertEqual(alert["rule"], "syn_activity")
        self.assertEqual(alert["severity"], "MEDIUM")
        self.assertEqual(alert["source_ip"], "192.0.2.10")
        self.assertEqual(alert["destination_ip"], "192.0.2.20")
        self.assertEqual(alert["syn_count"], 101)
        self.assertEqual(alert["packet_count"], 101)
        self.assertEqual(alert["syn_threshold"], 100)
        self.assertEqual(alert["start_timestamp"], 0.0)
        self.assertEqual(alert["end_timestamp"], 1.0)
        self.assertEqual(
            alert["packet_numbers"],
            list(range(1, 102)),
        )

    # Aceita SYN com flags adicionais, mas exclui qualquer combinação com ACK.
    def test_tcp_flags(self):
        cases = [
            (0x02, 1),   # SYN.
            (0xC2, 1),   # SYN com ECE e CWR.
            (0x12, 0),   # SYN+ACK.
            (0x10, 0),   # ACK.
            (0x04, 0),   # RST.
            (0x00, 0),   # Sem flags.
            (None, 0),   # Flags indisponíveis.
        ]

        for flags, expected_alerts in cases:
            with self.subTest(flags=flags):
                packets = [
                    make_syn_packet(0.0, tcp_flags=flags)
                    for _ in range(3)
                ]

                alerts = detect_syn_activity(
                    packets,
                    syn_threshold=2,
                )

                self.assertEqual(
                    len(alerts),
                    expected_alerts,
                )

    # Ignora outros protocolos e registos sem os IPs necessários.
    def test_unusable_records_are_ignored(self):
        cases = [
            {"transport_protocol": "UDP"},
            {"transport_protocol": None},
            {"source_ip": None},
            {"destination_ip": None},
        ]

        for overrides in cases:
            with self.subTest(overrides=overrides):
                packets = [
                    make_syn_packet(0.0, **overrides)
                    for _ in range(3)
                ]

                self.assertEqual(
                    detect_syn_activity(
                        packets,
                        syn_threshold=2,
                    ),
                    [],
                )

    # Inclui exatamente 10 segundos e exclui intervalos superiores.
    def test_time_window_boundary(self):
        for last_time, expected_alerts in (
            (10.0, 1),
            (10.001, 0),
        ):
            with self.subTest(last_time=last_time):
                packets = [
                    make_syn_packet(0.0),
                    make_syn_packet(0.0),
                    make_syn_packet(last_time),
                ]

                alerts = detect_syn_activity(
                    packets,
                    syn_threshold=2,
                )

                self.assertEqual(
                    len(alerts),
                    expected_alerts,
                )

    # Não junta pacotes de origens ou destinos diferentes.
    def test_ip_pairs_are_independent(self):
        packets = [
            make_syn_packet(0.0),
            make_syn_packet(1.0),
            make_syn_packet(
                2.0,
                source_ip="192.0.2.30",
            ),
            make_syn_packet(
                2.0,
                destination_ip="192.0.2.40",
            ),
        ]

        self.assertEqual(
            detect_syn_activity(packets, syn_threshold=2),
            [],
        )

    # Analisa por ordem temporal sem reordenar a lista original.
    def test_unsorted_input_preserves_packet_numbers(self):
        packets = [
            make_syn_packet(2.0),
            make_syn_packet(0.0),
            make_syn_packet(1.0),
        ]
        original_order = list(packets)

        alerts = detect_syn_activity(
            packets,
            syn_threshold=2,
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(packets, original_order)
        self.assertEqual(
            alerts[0]["packet_numbers"],
            [2, 3, 1],
        )

    # Mais pacotes do mesmo par não duplicam o primeiro alerta.
    def test_one_alert_per_pair(self):
        packets = [
            make_syn_packet(0.0)
            for _ in range(200)
        ]

        self.assertEqual(
            len(detect_syn_activity(packets)),
            1,
        )

    # Rejeita limites e janelas sem sentido.
    def test_invalid_settings(self):
        for settings in (
            {"syn_threshold": 0},
            {"syn_threshold": -1},
            {"window_seconds": 0},
            {"window_seconds": -1},
        ):
            with self.subTest(settings=settings):
                with self.assertRaises(ValueError):
                    detect_syn_activity([], **settings)


if __name__ == "__main__":
    unittest.main()
