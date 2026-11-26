import copy
import unittest

from PySide6.QtCore import QModelIndex, Qt

from ui.traffic_model import TrafficModel, format_tcp_flags


class TrafficModelTests(unittest.TestCase):
    def setUp(self):
        self.records = [
            dict(timestamp=100.0, length_bytes=54, source_ip="192.0.2.1",
                 destination_ip="192.0.2.2", transport_protocol="TCP",
                 source_port=50000, destination_port=80, tcp_flags=2),
            dict(timestamp=100.25, length_bytes=42, source_ip="192.0.2.2",
                 destination_ip="192.0.2.1", transport_protocol="UDP",
                 source_port=53, destination_port=0, tcp_flags=None),
            dict(timestamp=101.5, length_bytes=42, source_ip=None,
                 destination_ip=None, transport_protocol=None,
                 source_port=None, destination_port=None, tcp_flags=None),
        ]
        self.model = TrafficModel()
        self.model.set_packets(self.records)

    def displayed_row(self, row):
        return [self.model.data(self.model.index(row, column))
                for column in range(self.model.columnCount())]

    # Mantém as nove colunas, a formatação do tempo e os campos ausentes.
    def test_display_values_and_headers(self):
        self.assertEqual(self.displayed_row(0), [
            "1", "0.000000", "192.0.2.1", "192.0.2.2", "TCP",
            "50000", "80", "54", "SYN",
        ])
        self.assertEqual(self.displayed_row(2), [
            "3", "1.500000", "—", "—", "—", "—", "—", "42", "—",
        ])
        self.assertEqual([
            self.model.headerData(column, Qt.Orientation.Horizontal)
            for column in range(9)
        ], list(TrafficModel.HEADERS))

    def test_tcp_flag_combinations_and_missing_values(self):
        for value, expected in (
            (2, "SYN"), (18, "SYN, ACK"), (16, "ACK"),
            (0x1FF, "FIN, SYN, RST, PSH, ACK, URG, ECE, CWR, AE"),
            (0, "No flags"), (None, "—"),
        ):
            with self.subTest(value=value):
                self.assertEqual(format_tcp_flags(value), expected)

    # O filtro não renumera pacotes nem passa a contar o tempo a partir do resultado.
    def test_filter_preserves_original_number_and_time(self):
        self.assertEqual(self.model.apply_filters("", "UDP", -1), 1)
        self.assertEqual(self.displayed_row(0)[:2], ["2", "0.250000"])

    # IP e porta podem corresponder à origem ou ao destino; os filtros combinam-se.
    def test_combined_filters_and_exact_ip(self):
        for address, protocol, port, expected in (
            ("192.0.2.1", "TCP", 80, 1),
            ("192.0.2.2", "TCP", 50000, 1),
            ("192.0.2.1", "UDP", 53, 1),
            ("192.0.2.1", "TCP", 53, 0),
            ("192.0.2", "All", -1, 0),
        ):
            with self.subTest(address=address, protocol=protocol, port=port):
                self.assertEqual(
                    self.model.apply_filters(address, protocol, port), expected,
                )

    # A porta zero é válida e não equivale a Any; None pertence a Unclassified.
    def test_port_zero_and_unclassified(self):
        self.assertEqual(self.model.apply_filters("", "All", 0), 1)
        self.assertEqual(self.displayed_row(0)[0], "2")
        self.assertEqual(self.model.apply_filters("", "Unclassified", -1), 1)
        self.assertEqual(self.displayed_row(0)[0], "3")
        self.assertEqual(self.model.apply_filters("", "Unclassified", 0), 0)

    # Cada filtro considera a captura completa, sem alterar os dados para exportação.
    def test_changing_and_clearing_filters_preserves_records(self):
        original = copy.deepcopy(self.records)
        self.model.apply_filters("", "TCP", -1)
        self.assertEqual(self.model.apply_filters("", "UDP", -1), 1)
        self.assertEqual(self.model.apply_filters("", "All", -1), 3)
        self.assertEqual([self.displayed_row(row)[0] for row in range(3)],
                         ["1", "2", "3"])
        self.assertEqual(self.records, original)

    def test_replacing_capture_and_empty_results(self):
        self.model.apply_filters("", "TCP", -1)
        self.model.set_packets([self.records[1]])
        self.assertEqual(self.model.rowCount(), 1)
        self.assertEqual(self.displayed_row(0)[:2], ["1", "0.000000"])
        self.model.set_packets([])
        self.assertEqual(self.model.rowCount(), 0)
        self.assertEqual(self.model.apply_filters("", "All", -1), 0)
        self.assertIsNone(self.model.data(self.model.index(0, 0)))

    # O modelo é plano e não permite editar os registos capturados.
    def test_invalid_indexes_roles_and_read_only_flags(self):
        index = self.model.index(0, 0)
        self.assertEqual(self.model.rowCount(index), 0)
        self.assertEqual(self.model.columnCount(index), 0)
        self.assertIsNone(self.model.data(QModelIndex()))
        self.assertIsNone(self.model.data(index, Qt.ItemDataRole.EditRole))
        self.assertFalse(self.model.flags(index) & Qt.ItemFlag.ItemIsEditable)

    # Consultar o tamanho de uma captura grande não deve ler todos os seus pacotes.
    def test_large_capture_is_accessed_on_demand(self):
        packet = self.records[0]

        class LazyRecords:
            def __len__(self):
                return 1_000_000

            def __getitem__(self, index):
                if index not in (0, 999_999):
                    raise AssertionError("Unexpected eager packet access")
                return packet

        self.model.set_packets(LazyRecords())
        self.assertEqual(self.model.rowCount(), 1000)
        self.assertEqual(self.model.page_count(), 1000)
        self.assertEqual(self.model.apply_filters("", "All", -1), 1_000_000)
        self.model.set_page(999)
        self.assertEqual(self.displayed_row(999)[0], "1000000")

    # Os limites das páginas não devem perder nem duplicar pacotes.
    def test_page_boundaries_and_original_timestamps(self):
        records = [dict(self.records[0], timestamp=100.0 + index)
                   for index in range(2001)]
        self.model.set_packets(records)
        self.assertEqual(self.model.page_count(), 3)
        self.assertEqual(self.model.filtered_count(), 2001)
        self.assertEqual(self.displayed_row(999)[:2], ["1000", "999.000000"])
        self.model.set_page(1)
        self.assertEqual(self.displayed_row(0)[:2], ["1001", "1000.000000"])
        self.assertEqual(self.displayed_row(999)[0], "2000")
        self.model.set_page(2)
        self.assertEqual(self.model.rowCount(), 1)
        self.assertEqual(self.displayed_row(0)[:2], ["2001", "2000.000000"])
        self.model.set_page(0)
        self.assertEqual(self.displayed_row(0)[0], "1")

    # Um múltiplo exato não cria uma página vazia e a navegação fica dentro dos limites.
    def test_exact_page_size_and_invalid_page_bounds(self):
        self.model.set_packets([self.records[0]] * 2000)
        self.assertEqual(self.model.page_count(), 2)
        self.model.set_page(999)
        self.assertEqual(self.model.page_index, 1)
        self.assertEqual(self.model.rowCount(), 1000)
        self.model.set_page(-1)
        self.assertEqual(self.model.page_index, 0)
        self.model.set_packets([])
        self.model.set_page(10)
        self.assertEqual(self.model.page_index, 0)
        self.assertEqual(self.model.page_count(), 0)
        self.assertEqual(self.model.rowCount(), 0)

    # Procura também fora da página atual e pagina os resultados na ordem original.
    def test_filters_search_all_pages_and_reset_page(self):
        records = [dict(self.records[index % 2]) for index in range(4002)]
        self.model.set_packets(records)
        self.model.set_page(4)
        self.assertEqual(self.model.apply_filters("", "UDP", -1), 2001)
        self.assertEqual(self.model.page_index, 0)
        self.assertEqual(self.model.page_count(), 3)
        self.assertEqual(self.displayed_row(0)[0], "2")
        self.model.set_page(2)
        self.assertEqual(self.model.rowCount(), 1)
        self.assertEqual(self.displayed_row(0)[0], "4002")
        self.assertEqual(self.model.apply_filters("", "All", -1), 4002)
        self.assertEqual(self.model.page_index, 0)
        self.model.set_page(4)
        self.model.set_packets(self.records)
        self.assertEqual(self.model.page_index, 0)
        self.assertEqual(self.model.rowCount(), 3)


if __name__ == "__main__":
    unittest.main()
