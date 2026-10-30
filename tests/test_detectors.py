import unittest

from core.detectors import detect_port_scans


# Cria um registo com o mesmo formato produzido pelo parser.
def make_packet(
    timestamp,
    destination_port,
    source_ip="192.0.2.10",
    destination_ip="192.0.2.20",
    transport_protocol="TCP",
):
    return {
        "timestamp": timestamp,
        "length_bytes": 54,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "transport_protocol": transport_protocol,
        "source_port": 50000,
        "destination_port": destination_port,
        "tcp_flags": 2 if transport_protocol == "TCP" else None,
    }


class PortScanTests(unittest.TestCase):
    # Uma captura vazia não gera alertas.
    def test_empty_capture(self):
        self.assertEqual(detect_port_scans([]), [])

    # O limite exige mais de 20 portas, tanto para TCP como para UDP.
    def test_threshold_and_alert_evidence(self):
        for transport in ("TCP", "UDP"):
            with self.subTest(transport=transport):
                packets = [
                    make_packet(
                        0.0,
                        port,
                        transport_protocol=transport,
                    )
                    for port in range(1, 22)
                ]

                self.assertEqual(
                    detect_port_scans(packets[:20]),
                    [],
                )

                alerts = detect_port_scans(packets)

                self.assertEqual(len(alerts), 1)
                alert = alerts[0]

                self.assertEqual(alert["severity"], "MEDIUM")
                self.assertEqual(alert["source_ip"], "192.0.2.10")
                self.assertEqual(alert["destination_ip"], "192.0.2.20")
                self.assertEqual(alert["unique_port_count"], 21)
                self.assertEqual(alert["packet_count"], 21)
                self.assertEqual(
                    alert["destination_ports"],
                    list(range(1, 22)),
                )
                self.assertEqual(
                    alert["packet_numbers"],
                    list(range(1, 22)),
                )

    # Muitos pacotes para a mesma porta não constituem esta regra.
    def test_repeated_port_does_not_trigger(self):
        packets = [
            make_packet(index / 100, 80)
            for index in range(100)
        ]

        self.assertEqual(detect_port_scans(packets), [])

    # Inclui o limite exato de 10 segundos e exclui valores superiores.
    def test_time_window_boundary(self):
        for last_time, expected_alerts in (
            (10.0, 1),
            (10.001, 0),
        ):
            with self.subTest(last_time=last_time):
                packets = [
                    make_packet(0.0, port)
                    for port in range(1, 21)
                ]
                packets.append(make_packet(last_time, 21))

                self.assertEqual(
                    len(detect_port_scans(packets)),
                    expected_alerts,
                )

    # Não mistura contactos de origens ou destinos diferentes.
    def test_ip_pairs_are_independent(self):
        packets = [
            make_packet(0.0, port)
            for port in range(1, 21)
        ]

        packets.extend(
            [
                make_packet(
                    1.0, 21, source_ip="192.0.2.30"
                ),
                make_packet(
                    1.0, 22, destination_ip="192.0.2.40"
                ),
            ]
        )

        self.assertEqual(detect_port_scans(packets), [])

    # Expirar um pacote não remove uma porta que ainda tem outro na janela.
    def test_repeated_port_remains_after_old_packet_expires(self):
        packets = [
            make_packet(0.0, 1),
            make_packet(9.0, 1),
        ]
        packets.extend(
            make_packet(10.5, port)
            for port in range(2, 22)
        )

        alerts = detect_port_scans(packets)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["unique_port_count"], 21)
        self.assertEqual(alerts[0]["start_timestamp"], 9.0)
        self.assertNotIn(1, alerts[0]["packet_numbers"])

    # Ordenar para analisar não deve alterar a ordem da captura original.
    def test_unsorted_input_preserves_original_order(self):
        packets = [
            make_packet(float(index), index + 1)
            for index in range(21)
        ]
        packets.reverse()
        original_order = list(packets)

        alerts = detect_port_scans(
            packets,
            window_seconds=20.0,
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(packets, original_order)
        self.assertEqual(
            alerts[0]["packet_numbers"],
            list(range(21, 0, -1)),
        )

    # Registos sem IP ou porta não causam falsos alertas nem erros.
    def test_missing_fields_are_ignored(self):
        packets = [
            make_packet(0.0, 80, source_ip=None),
            make_packet(0.0, 81, destination_ip=None),
            make_packet(0.0, None),
            make_packet(0.0, 82, transport_protocol=None),
        ]

        self.assertEqual(
            detect_port_scans(packets, port_threshold=1),
            [],
        )

    # Os pacotes seguintes do mesmo par não duplicam o primeiro alerta.
    def test_one_alert_per_pair(self):
        packets = [
            make_packet(0.0, port)
            for port in range(1, 101)
        ]

        self.assertEqual(len(detect_port_scans(packets)), 1)


if __name__ == "__main__":
    unittest.main()