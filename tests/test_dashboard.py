import csv
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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

    # A numeração da evidência continua a referir-se ao PCAP mesmo com pacotes intercalados.
    def test_alert_packets_navigation_and_filters(self):
        window = self.window
        records = self.records.copy()
        records.insert(1, dict(records[0], transport_protocol="UDP", source_ip="192.0.2.3"))
        alerts = detect_port_scans(records) + detect_syn_activity(records)
        self.load(records, alerts)
        model = window.traffic_view.packet_model
        window.transport_filter_input.setCurrentText("UDP")
        window.dashboard.evidence_button.click()
        window.alerts_view.view_packets_button.click()
        self.assertEqual(window.tabs.currentIndex(), window.traffic_tab_index)
        self.assertEqual(window.packet_count_label.text(), "Packets: 21 / 102")
        self.assertEqual([model.data(model.index(i, 0)) for i in range(21)],
                         [str(n) for n in [1, *range(3, 23)]])
        window.port_filter_input.setValue(1)
        self.assertEqual(model.filtered_count(), 1)
        window.tabs.setCurrentIndex(window.alerts_tab_index)
        window.alerts_view.select_alert(1)
        window.alerts_view.view_packets_button.click()
        self.assertEqual(model.filtered_count(), 101)
        self.assertIn("High SYN Activity", window.evidence_label.text())
        window.transport_filter_input.setCurrentText("UDP")
        self.assertEqual(model.filtered_count(), 0)
        window.show_all_button.click()
        self.assertEqual(window.packet_count_label.text(), "Packets: 102 / 102")
        self.assertTrue(window.evidence_panel.isHidden())
        self.assertEqual(model.data(model.index(1, 0)), "2")

    def test_reloading_while_viewing_evidence_discards_old_packet_numbers(self):
        self.load(self.records, detect_port_scans(self.records))
        self.window.alerts_view.view_packets_button.click()
        self.load(self.records[:2], [])
        self.assertTrue(self.window.evidence_panel.isHidden())
        self.assertFalse(self.window.alerts_view.view_packets_button.isEnabled())
        self.assertEqual(self.window.packet_count_label.text(), "Packets: 2 / 2")

    # A exportação usa os pacotes originais mesmo com lacunas e um filtro sem resultados.
    def test_export_evidence_keeps_original_numbers_and_ignores_manual_filter(self):
        records = self.records.copy()
        records.insert(0, dict(records[0], source_ip="192.0.2.99"))
        alerts = detect_port_scans(records)
        self.load(records, alerts)
        self.window.alerts_view.view_packets_button.click()
        self.window.transport_filter_input.setCurrentText("UDP")
        self.assertEqual(self.window.traffic_view.packet_model.filtered_count(), 0)
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("ui.main_window.QFileDialog") as dialog,
            patch("ui.main_window.QMessageBox.information"),
        ):
            path = Path(directory) / "evidence.csv"
            dialog.return_value.selectedFiles.return_value = [str(path)]
            self.window.export_evidence_button.click()
            with path.open(encoding="utf-8-sig", newline="") as stream:
                rows = list(csv.DictReader(stream))
        self.assertEqual([int(row["packet_number"]) for row in rows], list(range(2, 23)))
        self.assertEqual([int(row["destination_port"]) for row in rows], list(range(1, 22)))

    def test_switch_host_ranking_after_capture_replacement(self):
        dashboard = self.window.dashboard
        self.load(self.records, [])
        dashboard.host_direction.setCurrentText("Destination")
        self.assertEqual(dashboard.source_table.item(0, 0).text(), "192.0.2.2")
        self.load([], [])
        self.assertEqual(dashboard.source_table.rowCount(), 0)
        self.load(self.records[:1], [])
        dashboard.host_direction.setCurrentText("Source")
        self.assertEqual(dashboard.source_table.item(0, 0).text(), "192.0.2.1")

    def test_enter_applies_pending_ip_filter_and_scope_switch_cancels_it(self):
        w = self.window
        self.load(self.records, detect_port_scans(self.records))
        w.ip_filter_input.setText("192.0.2.99")
        self.assertTrue(w.ip_filter_timer.isActive())
        self.assertEqual(w.traffic_view.packet_model.filtered_count(), 101)
        w.ip_filter_input.returnPressed.emit()
        self.assertFalse(w.ip_filter_timer.isActive())
        self.assertEqual(w.traffic_view.packet_model.filtered_count(), 0)
        w.ip_filter_input.setText("192.0.2.")
        w.alerts_view.view_packets_button.click()
        self.assertFalse(w.ip_filter_timer.isActive())
        self.assertEqual(w.traffic_view.packet_model.filtered_count(), 21)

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
