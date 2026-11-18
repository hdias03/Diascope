import unittest

from PySide6.QtWidgets import QApplication

from core.detectors import detect_port_scans, detect_syn_activity
from core.statistics import calculate_statistics, calculate_traffic_rankings
from ui.main_window import MainWindow


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([
            "dashboard-tests", "-platform", "offscreen",
        ])

    def setUp(self):
        self.window = MainWindow()
        self.addCleanup(self.window.deleteLater)
        self.records = [dict(
            timestamp=index / 20, length_bytes=60,
            source_ip="192.0.2.1", destination_ip="192.0.2.2",
            transport_protocol="TCP", source_port=50000,
            destination_port=index % 21 + 1, tcp_flags=2,
        ) for index in range(101)]

    def load(self, records, alerts):
        statistics = calculate_statistics(records)
        statistics.update(calculate_traffic_rankings(records))
        self.window.on_capture_loaded("capture.pcap", records, alerts, statistics)

    # A evidência abre o alerta apresentado, mesmo havendo várias regras na captura.
    def test_summary_navigation_matches_first_alert(self):
        alerts = detect_port_scans(self.records) + detect_syn_activity(self.records)
        self.assertEqual(len(alerts), 2)
        self.load(self.records, alerts)
        dashboard = self.window.dashboard
        self.assertEqual(dashboard.alert_title.text(), alerts[0]["title"])
        self.assertIn("first of 2", dashboard.alert_position.text())
        dashboard.evidence_button.click()
        self.assertEqual(self.window.tabs.currentIndex(), self.window.alerts_tab_index)
        self.assertEqual(self.window.alerts_view.table.currentRow(), 0)
        self.assertIn(alerts[0]["title"], self.window.alerts_view.evidence_text.toPlainText())

    # Trocar para uma captura vazia limpa os valores e o alerta antigo.
    def test_empty_capture_clears_previous_summary(self):
        dashboard = self.window.dashboard
        self.assertEqual(dashboard.metric_labels["total_packets"].text(), "—")
        self.assertFalse(dashboard.evidence_button.isEnabled())
        self.load(self.records, detect_syn_activity(self.records))
        self.assertIn("101 SYN", dashboard.alert_observation.text())
        self.load([], [])
        self.assertEqual(dashboard.metric_labels["total_packets"].text(), "0")
        self.assertEqual(dashboard.source_table.rowCount(), 0)
        self.assertEqual(dashboard.port_table.rowCount(), 0)
        self.assertEqual(dashboard.protocol_table.rowCount(), 0)
        self.assertEqual(dashboard.alert_pair.text(), "")
        self.assertEqual(dashboard.alert_title.text(), "No alerts generated")
        self.assertFalse(dashboard.evidence_button.isEnabled())

    # Os gráficos representam a captura completa, mesmo após filtrar a tabela.
    def test_charts_keep_full_capture_when_traffic_is_filtered(self):
        self.load(self.records, [])
        dashboard = self.window.dashboard
        bars = dashboard.protocol_chart.axes.patches
        self.assertEqual([bar.get_width() for bar in bars], [101])
        series = dashboard.timeline_chart.axes.patches[-1].get_data().values
        self.assertEqual(sum(series), 6060)
        self.window.transport_filter_input.setCurrentText("UDP")
        self.assertEqual(self.window.traffic_view.packet_model.filtered_count(), 0)
        self.assertEqual([bar.get_width() for bar in bars], [101])
        self.assertEqual(sum(dashboard.timeline_chart.axes.patches[-1].get_data().values), 6060)

    # Substituir a captura remove barras e curvas antigas, incluindo ao abrir uma vazia.
    def test_charts_replace_and_clear_previous_data(self):
        self.load(self.records, [])
        replacement = [dict(self.records[0], transport_protocol=None, length_bytes=42)]
        self.load(replacement, [])
        dashboard = self.window.dashboard
        self.assertEqual([tick.get_text() for tick in dashboard.protocol_chart.axes.get_yticklabels()],
                         ["Unclassified"])
        self.assertEqual(sum(dashboard.timeline_chart.axes.patches[-1].get_data().values), 42)
        self.load([], [])
        self.assertEqual(len(dashboard.protocol_chart.axes.patches), 0)
        self.assertEqual(len(dashboard.timeline_chart.axes.patches), 0)
        self.assertIn("No packets", dashboard.timeline_chart.accessibleDescription())


if __name__ == "__main__":
    unittest.main()
