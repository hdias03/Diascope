import unittest

from PySide6.QtWidgets import QApplication

from core.detectors import detect_port_scans, detect_syn_activity
from ui.alerts_view import AlertsView


class AlertsViewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([
            "alerts-tests", "-platform", "offscreen",
        ])

    def setUp(self):
        self.view = AlertsView()
        self.addCleanup(self.view.deleteLater)
        records = [dict(
            timestamp=index / 20, length_bytes=60,
            source_ip="192.0.2.1", destination_ip="192.0.2.2",
            transport_protocol="TCP", source_port=50000,
            destination_port=index % 21 + 1, tcp_flags=2,
        ) for index in range(101)]
        self.alerts = detect_port_scans(records) + detect_syn_activity(records)

    # A seleção apresenta a regra certa e todos os números originais dos pacotes.
    def test_selection_changes_visible_evidence(self):
        self.view.display_alerts(self.alerts)
        self.assertIn("Destination ports:", self.view.evidence_text.toPlainText())
        self.view.select_alert(1)
        evidence = self.view.evidence_text.toPlainText()
        self.assertIn("101 SYN packets without ACK", evidence)
        self.assertIn("Retransmissions are included", evidence)
        self.assertIn("Threshold: >100 SYN packets / 10 s", evidence)
        self.assertIn("Packet numbers: " + ", ".join(map(str, range(1, 102))), evidence)
        self.assertNotIn("Destination ports:", evidence)
        self.assertTrue(self.view.evidence_text.isReadOnly())

    # Uma nova captura não pode deixar evidência nem seleção antigas visíveis.
    def test_replacing_alerts_resets_selection_and_empty_clears_details(self):
        self.view.display_alerts(self.alerts)
        self.view.select_alert(1)
        self.view.display_alerts(self.alerts[:1])
        self.assertEqual(self.view.table.currentRow(), 0)
        self.assertIn("Destination ports:", self.view.evidence_text.toPlainText())
        self.view.display_alerts([])
        self.assertEqual(self.view.table.rowCount(), 0)
        self.assertEqual(self.view.evidence_text.toPlainText(), "")
        self.assertIn("No alerts generated", self.view.summary_label.text())
        self.view.select_alert(0)
        self.assertEqual(self.view.evidence_text.toPlainText(), "")


if __name__ == "__main__":
    unittest.main()
