import unittest
from unittest.mock import MagicMock, patch

from PySide6.QtWidgets import QApplication
from scapy.all import Ether, IP, UDP

from core.detectors import DEFAULT_SETTINGS
from core.processing import CaptureCancelled
from ui.live_capture import LiveCaptureWorker
from ui.main_window import MainWindow


class LiveCaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.worker = LiveCaptureWorker("Lab", "device-id", settings=DEFAULT_SETTINGS)
        self.listener = MagicMock()
        self.open_socket = self.enterContext(patch("ui.live_capture.conf.L2listen"))
        self.open_socket.return_value.__enter__.return_value = self.listener

    def test_packet_limit_closes_socket_and_runs_regular_analysis(self):
        self.listener.select.return_value = [self.listener]
        self.listener.recv.return_value = Ether() / IP(src="192.0.2.1", dst="192.0.2.2") / UDP()
        results = []
        self.worker.loaded.connect(lambda *args: results.append(args))
        with patch("ui.live_capture.MAX_LIVE_PACKETS", 2):
            self.worker.run()
        name, records, alerts, statistics = results[0]
        self.assertEqual((name, len(records), alerts), ("Lab", 2, []))
        self.assertEqual(records[0]["transport_protocol"], "UDP")
        self.assertEqual(statistics["total_packets"], 2)
        self.open_socket.assert_called_once_with(iface="device-id", promisc=False)
        self.open_socket.return_value.__exit__.assert_called_once()

    def test_idle_interface_can_stop_or_cancel(self):
        def stop_on_poll(*args):
            self.worker.stop_recording()
            return []

        self.listener.select.side_effect = stop_on_poll
        self.assertEqual(self.worker._read_records(), [])
        self.worker.cancel()
        with self.assertRaises(CaptureCancelled):
            self.worker._read_records()
        self.open_socket.assert_called_once()

    def test_live_session_reaches_dashboard_and_export_controls(self):
        window = MainWindow()
        self.addCleanup(window.close)
        self.listener.select.return_value = [self.listener]
        self.listener.recv.return_value = Ether() / IP() / UDP()
        with (
            patch("ui.main_window.capture_interfaces", return_value=[("Lab", "device-id")]),
            patch("ui.main_window.QInputDialog.getItem", return_value=("1. Lab", True)),
            patch("ui.live_capture.MAX_LIVE_PACKETS", 1),
            patch.object(LiveCaptureWorker, "start"),
        ):
            window.live_button.click()
            self.assertFalse(window.open_button.isEnabled())
            window.capture_worker.run()
            window.on_loading_finished()
        self.assertIsNone(window.capture_path)
        self.assertEqual(window.file_label.text(), "Live · Lab")
        self.assertEqual(window.dashboard.capture_name.text(), "Lab")
        self.assertEqual(len(window.packet_records), 1)
        self.assertTrue(window.export_packets_button.isEnabled())

    def test_time_limit_ends_an_idle_session(self):
        self.listener.select.return_value = []
        with patch("ui.live_capture.monotonic", side_effect=[0, 0, 60]):
            self.assertEqual(self.worker._read_records(), [])
        self.listener.select.assert_called_once()
        self.listener.recv.assert_not_called()

    def test_cancel_during_capture_discards_partial_session_and_closes_socket(self):
        self.listener.select.return_value = [self.listener]

        def receive_then_cancel():
            self.worker.cancel()
            return Ether() / IP() / UDP()

        self.listener.recv.side_effect = receive_then_cancel
        cancelled, loaded = [], []
        self.worker.cancelled.connect(lambda: cancelled.append(True))
        self.worker.loaded.connect(lambda *args: loaded.append(args))
        self.worker.run()
        self.assertEqual(cancelled, [True])
        self.assertEqual(loaded, [])
        self.open_socket.return_value.__exit__.assert_called_once()
