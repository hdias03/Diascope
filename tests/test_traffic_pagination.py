import unittest
from unittest.mock import patch

from PySide6.QtGui import QAccessible
from PySide6.QtWidgets import QApplication

from core.statistics import calculate_statistics, calculate_traffic_rankings
from ui.main_window import MainWindow
from ui.traffic_view import TrafficView


class TrafficPaginationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Exercita os widgets reais sem abrir uma janela no ambiente de trabalho.
        cls.app = QApplication.instance() or QApplication([
            "pagination-tests", "-platform", "offscreen",
        ])

    def setUp(self):
        packet = dict(
            timestamp=100.0, length_bytes=54, source_ip="192.0.2.1",
            destination_ip="192.0.2.2", transport_protocol="TCP",
            source_port=1234, destination_port=80, tcp_flags=2,
        )
        self.records = [dict(packet, timestamp=100.0 + row) for row in range(2001)]
        self.view = TrafficView()
        self.addCleanup(self.view.deleteLater)

    # Verifica os controlos reais, incluindo o salto direto para uma página.
    def test_navigation_controls_and_range(self):
        self.view.display_packets(self.records)
        self.assertEqual(self.view.page_input.maximum(), 3)
        self.assertFalse(self.view.previous_button.isEnabled())
        self.assertEqual(self.view.range_label.text(),
                         "Showing 1-1000 of 2001 matching packets")
        self.view.next_button.click()
        self.assertEqual(self.view.packet_model.page_index, 1)
        self.assertEqual(self.view.page_input.value(), 2)
        self.view.last_button.click()
        self.assertEqual(self.view.range_label.text(),
                         "Showing 2001-2001 of 2001 matching packets")
        self.assertFalse(self.view.next_button.isEnabled())
        self.assertFalse(self.view.last_button.isEnabled())
        self.view.previous_button.click()
        self.assertEqual(self.view.packet_model.page_index, 1)
        self.view.first_button.click()
        self.assertEqual(self.view.packet_model.page_index, 0)
        self.view.page_input.setValue(3)
        self.assertEqual(self.view.packet_model.page_index, 2)

    # Sem resultados, não existem páginas navegáveis; limpar o filtro repõe a primeira.
    def test_empty_filter_disables_navigation(self):
        self.view.display_packets(self.records)
        self.view.last_button.click()
        self.assertEqual(self.view.apply_filters("", "UDP", -1), 0)
        self.assertEqual(self.view.range_label.text(), "No matching packets")
        self.assertEqual(self.view.page_input.value(), 0)
        self.assertEqual(self.view.page_total_label.text(), "of 0")
        for control in (
            self.view.first_button, self.view.previous_button, self.view.next_button,
            self.view.last_button, self.view.page_input,
        ):
            self.assertFalse(control.isEnabled())
        self.assertEqual(self.view.apply_filters("", "All", -1), 2001)
        self.assertEqual(self.view.page_input.value(), 1)
        self.assertTrue(self.view.next_button.isEnabled())

    # A acessibilidade recebe apenas as células da página, mesmo numa captura enorme.
    def test_accessibility_is_bounded_by_page_size(self):
        self.view.display_packets([self.records[0]] * 961180)
        self.assertEqual(self.view.packet_model.page_count(), 962)
        interface = QAccessible.queryAccessibleInterface(self.view.table)
        # Inclui margem para cabeçalhos, sem depender da sua representação exata no Qt.
        self.assertLessEqual(interface.childCount(), 11000)
        self.view.last_button.click()
        self.assertEqual(self.view.packet_model.rowCount(), 180)
        model = self.view.packet_model
        self.assertEqual(model.data(model.index(179, 0)), "961180")
        self.assertLessEqual(interface.childCount(), 2000)

    # A janela conta todos os resultados e entrega a captura completa ao exportador.
    def test_main_window_counts_and_export_keep_full_capture(self):
        window = MainWindow()
        self.addCleanup(window.deleteLater)
        statistics = calculate_statistics(self.records)
        statistics.update(calculate_traffic_rankings(self.records))
        window.on_capture_loaded("capture.pcap", self.records, [], statistics)
        window.traffic_view.last_button.click()
        self.assertEqual(window.packet_count_label.text(), "Packets: 2001 / 2001")
        window.transport_filter_input.setCurrentText("UDP")
        self.assertEqual(window.packet_count_label.text(), "Packets: 0 / 2001")
        with patch.object(window, "_export_csv") as export:
            window.export_packets()
        self.assertEqual(export.call_args.args[0], "packet")
        self.assertIs(export.call_args.args[1], self.records)
        window.transport_filter_input.setCurrentText("All")
        self.assertEqual(window.traffic_view.page_input.value(), 1)
        self.assertEqual(window.packet_count_label.text(), "Packets: 2001 / 2001")


if __name__ == "__main__":
    unittest.main()
