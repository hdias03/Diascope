import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from threading import Event
from unittest.mock import MagicMock, patch

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QDialogButtonBox
from scapy.all import Ether, IP, TCP, wrpcap
from scapy.utils import PcapNgWriter

from core.detectors import DEFAULT_SETTINGS, detect_port_scans, detect_syn_activity
from core.parser import extract_packet_info, parse_pcap
from core.processing import CaptureCancelled
from core.statistics import (
    calculate_statistics, calculate_traffic_rankings, calculate_traffic_timeline,
)
from ui.capture_worker import CaptureWorker
from ui.main_window import MainWindow


def packet_records(count=3):
    return [dict(
        timestamp=index / 100, length_bytes=54,
        source_ip="192.0.2.1", destination_ip="192.0.2.2",
        transport_protocol="TCP", source_port=50000,
        destination_port=index % 21 + 1, tcp_flags=2,
    ) for index in range(count)]


class CaptureReadingTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "capture.pcap"
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=50000, dport=443)
        )
        wrpcap(str(self.path), [packet] * 3)

    def test_progress_reports_initial_and_final_counts_without_changing_records(self):
        counts = []
        records = parse_pcap(self.path, progress_callback=counts.append)
        self.assertEqual(counts[0], 0)
        self.assertEqual(counts[-1], 3)
        self.assertEqual(counts, sorted(counts))
        self.assertEqual(records, parse_pcap(self.path))

    def test_cancelling_during_reading_closes_file(self):
        cancelled = Event()

        def extract_and_cancel(packet):
            result = extract_packet_info(packet)
            cancelled.set()
            return result

        with self.path.open("rb") as stream:
            with (
                patch("core.parser.open", return_value=stream),
                patch("core.parser.extract_packet_info", side_effect=extract_and_cancel) as extract,
            ):
                with self.assertRaises(CaptureCancelled):
                    parse_pcap(self.path, cancel_requested=cancelled.is_set)
            self.assertTrue(stream.closed)
            self.assertEqual(extract.call_count, 1)

    def test_cancel_before_reading_does_not_open_file(self):
        with patch("core.parser.open") as open_file:
            with self.assertRaises(CaptureCancelled):
                parse_pcap(self.path, cancel_requested=lambda: True)
        open_file.assert_not_called()


class AnalysisCancellationTests(unittest.TestCase):
    def test_detectors_cancel_during_iteration(self):
        records = [dict(row, source_ip=None) for row in packet_records(600)]
        for detector in (detect_port_scans, detect_syn_activity):
            with self.subTest(detector=detector.__name__):
                checkpoints = 0

                def cancel_requested():
                    nonlocal checkpoints
                    checkpoints += 1
                    return checkpoints == 3

                with self.assertRaises(CaptureCancelled):
                    detector(records, cancel_requested=cancel_requested)

    def test_timeline_cancels_during_aggregation(self):
        checkpoints = 0

        def cancel_requested():
            nonlocal checkpoints
            checkpoints += 1
            return checkpoints == 3

        with self.assertRaises(CaptureCancelled):
            calculate_traffic_timeline(packet_records(2000), cancel_requested=cancel_requested)

    def test_statistics_and_rankings_honour_cancellation_after_dataframe_creation(self):
        import pandas as pd

        dataframe_class = pd.DataFrame
        for function in (calculate_statistics, calculate_traffic_rankings):
            with self.subTest(function=function.__name__):
                cancelled = Event()

                def create_dataframe(*args, **kwargs):
                    result = dataframe_class(*args, **kwargs)
                    cancelled.set()
                    return result

                with patch("core.statistics.pd.DataFrame", side_effect=create_dataframe):
                    with self.assertRaises(CaptureCancelled):
                        function(packet_records(), cancel_requested=cancelled.is_set)


class CaptureWorkerProgressTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([
            "capture-loading-tests", "-platform", "offscreen",
        ])

    def test_success_reports_all_analysis_stages_and_complete_results(self):
        worker = CaptureWorker("capture.pcap")
        stages, results = [], []
        worker.progress.connect(lambda stage, count: stages.append((stage, count)))
        worker.loaded.connect(lambda *args: results.append(args))
        records = packet_records(101)

        def read_capture(path, *, progress_callback, cancel_requested):
            progress_callback(0)
            progress_callback(len(records))
            return records

        with patch("ui.capture_worker.parse_pcap", side_effect=read_capture):
            worker.run()
        self.assertEqual(stages, [
            ("Reading capture", 0), ("Reading capture", 101),
            ("Detecting port scans", 101), ("Detecting SYN activity", 101),
            ("Detecting TCP resets", 101), ("Calculating statistics", 101), ("Calculating rankings", 101),
        ])
        self.assertEqual(len(results), 1)
        self.assertIs(results[0][1], records)
        self.assertEqual(len(results[0][2]), 2)
        self.assertEqual(results[0][3]["total_packets"], 101)

    def test_cancel_at_each_analysis_stage_never_emits_results_or_failure(self):
        for target_stage in (
            "Detecting port scans", "Detecting SYN activity",
            "Detecting TCP resets", "Calculating statistics", "Calculating rankings",
        ):
            with self.subTest(stage=target_stage):
                worker = CaptureWorker("capture.pcap")
                cancellations, results, failures = [], [], []
                worker.cancelled.connect(lambda: cancellations.append(True))
                worker.loaded.connect(lambda *args: results.append(args))
                worker.failed.connect(failures.append)
                worker.progress.connect(
                    lambda stage, count: worker.cancel() if stage == target_stage else None
                )
                with patch("ui.capture_worker.parse_pcap", return_value=packet_records()):
                    worker.run()
                self.assertEqual(cancellations, [True])
                self.assertEqual(results, [])
                self.assertEqual(failures, [])

    def test_reanalysis_orders_records_once_and_keeps_original_evidence_numbers(self):
        rows = packet_records(6)
        for row, timestamp, flags in zip(rows, [3, 1, 1, 0, 1, 2], [2, 4, 2, 4, 2, 4]):
            row.update(timestamp=timestamp, tcp_flags=flags)
        records = MagicMock(spec=list)
        records.__len__.return_value = len(rows)
        records.__iter__.return_value = rows
        settings = replace(DEFAULT_SETTINGS, port_threshold=1, syn_threshold=1, rst_threshold=1)
        worker = CaptureWorker("", settings=settings, packet_records=records)
        results = []
        worker.alerts_updated.connect(results.append)

        worker.run()

        records.__iter__.assert_called_once()
        self.assertEqual(len(results), 1)
        self.assertEqual(
            [(alert["rule"], alert["packet_numbers"]) for alert in results[0]],
            [("port_scan", [4, 2]), ("syn_activity", [3, 5]), ("tcp_resets", [4, 2])],
        )

    def test_cancel_from_ui_thread_finishes_background_worker(self):
        entered, release = Event(), Event()
        worker = CaptureWorker("capture.pcap")
        cancellations, results = [], []
        worker.cancelled.connect(lambda: cancellations.append(True))
        worker.loaded.connect(lambda *args: results.append(args))

        def held_read(path, **kwargs):
            entered.set()
            if not release.wait(5):
                raise RuntimeError("Test did not release capture reading")
            return packet_records()

        with patch("ui.capture_worker.parse_pcap", side_effect=held_read):
            worker.start()
            try:
                self.assertTrue(entered.wait(5))
                worker.cancel()
            finally:
                release.set()
                self.assertTrue(worker.wait(5000))
        self.app.processEvents()
        self.assertEqual(cancellations, [True])
        self.assertEqual(results, [])


class CaptureLoadingWindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([
            "capture-loading-window-tests", "-platform", "offscreen",
        ])

    def setUp(self):
        self.window = MainWindow()
        self.addCleanup(self.window.deleteLater)
        self.records = packet_records()
        self.statistics = calculate_statistics(self.records)
        self.statistics.update(calculate_traffic_rankings(self.records))

    def start_loading(self):
        with (
            patch("ui.main_window.QFileDialog.getOpenFileName", return_value=("new.pcap", "")),
            patch.object(CaptureWorker, "start"),
        ):
            self.window.open_capture()

    def test_open_capture_offers_pcapng_and_loads_it_into_the_window(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.pcapng"
            with PcapNgWriter(str(path)) as writer:
                writer.write(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                             / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(dport=443))
            with (
                patch("ui.main_window.QFileDialog.getOpenFileName", return_value=(str(path), "")) as dialog,
                patch.object(CaptureWorker, "start"),
            ):
                self.window.open_button.click()
            default_filter = dialog.call_args.args[3].split(";;")[0]
            self.assertIn("*.pcap *.pcapng", default_filter)
            self.window.capture_worker.run()
            self.window.on_loading_finished()

        self.assertEqual(self.window.capture_path, path)
        self.assertEqual(self.window.capture_statistics["total_packets"], 1)
        self.assertEqual(self.window.packet_records[0]["destination_port"], 443)

    def test_late_results_after_cancel_preserve_previous_capture_and_restore_controls(self):
        window = self.window
        window.on_capture_loaded("previous.pcap", self.records, [], self.statistics)
        self.start_loading()
        self.assertFalse(window.loading_panel.isHidden())
        self.assertFalse(window.open_button.isEnabled())
        self.assertFalse(window.export_packets_button.isEnabled())
        window.on_loading_progress("Reading capture", 1234)
        self.assertIn("1,234 packets read", window.loading_label.text())
        window.cancel_button.click()
        self.assertFalse(window.cancel_button.isEnabled())
        window.on_loading_progress("Calculating statistics", 9999)
        self.assertIn("Cancelling", window.loading_label.text())
        window.on_capture_loaded("new.pcap", [], [], calculate_statistics([]))
        with patch("ui.main_window.QMessageBox.warning") as warning:
            window.on_capture_failed("Queued error")
        warning.assert_not_called()
        self.assertIs(window.packet_records, self.records)
        self.assertEqual(window.capture_path, Path("previous.pcap"))
        self.assertEqual(window.dashboard.metric_labels["total_packets"].text(), "3")
        window.on_loading_finished()
        self.assertTrue(window.loading_panel.isHidden())
        self.assertIsNone(window.capture_worker)
        self.assertTrue(window.open_button.isEnabled())
        self.assertTrue(window.export_packets_button.isEnabled())
        self.assertIn("previous capture kept", window.statusBar().currentMessage())

        self.start_loading()
        self.assertTrue(window.cancel_button.isEnabled())
        window.on_capture_loaded("new.pcap", self.records, [], self.statistics)
        window.on_loading_finished()
        self.assertEqual(window.capture_path, Path("new.pcap"))
        self.assertIn("Capture loaded", window.statusBar().currentMessage())

    def test_cancel_without_previous_capture_keeps_exports_disabled(self):
        self.start_loading()
        self.window.cancel_loading()
        self.window.on_loading_finished()
        self.assertIsNone(self.window.capture_path)
        self.assertFalse(self.window.export_packets_button.isEnabled())
        self.assertFalse(self.window.export_alerts_button.isEnabled())
        self.assertIn("no capture loaded", self.window.statusBar().currentMessage())

    def edit_settings(self, action, *, restore=False, **values):
        def interact():
            dialog = self.app.activeModalWidget()
            buttons = dialog.findChild(QDialogButtonBox)
            if restore:
                buttons.button(QDialogButtonBox.StandardButton.RestoreDefaults).click()
            for name, value in values.items():
                getattr(dialog, name).setValue(value)
            buttons.button(action).click()

        QTimer.singleShot(0, interact)
        self.window.alerts_view.settings_button.click()

    def test_custom_settings_apply_to_future_captures_and_reset_is_a_draft(self):
        window = self.window
        apply = QDialogButtonBox.StandardButton.Apply
        self.edit_settings(apply, port_threshold=2, port_window=0.025, syn_threshold=1, syn_window=0.005)
        custom = replace(DEFAULT_SETTINGS, port_threshold=2, port_window_seconds=0.025,
                         syn_threshold=1, syn_window_seconds=0.005)
        self.assertEqual(window.detection_settings, custom)
        self.edit_settings(QDialogButtonBox.StandardButton.Cancel, restore=True)
        self.assertEqual(window.detection_settings, custom)
        self.start_loading()
        with patch("ui.capture_worker.parse_pcap", return_value=self.records):
            window.capture_worker.run()
        window.on_loading_finished()
        self.assertEqual([alert["rule"] for alert in window.alert_records], ["port_scan"])
        self.assertEqual(window.alert_records[0]["window_seconds"], 0.025)

    def test_reanalysis_updates_evidence_and_overview_at_strict_threshold(self):
        window = self.window
        records = packet_records(101)
        self.start_loading()
        with patch("ui.capture_worker.parse_pcap", return_value=records):
            window.capture_worker.run()
        window.on_loading_finished()
        self.assertEqual([alert["rule"] for alert in window.alert_records], ["port_scan", "syn_activity"])
        statistics = window.capture_statistics
        window.show_alert_packets(0)
        with (
            patch.object(CaptureWorker, "start"),
            patch("ui.capture_worker.parse_pcap") as read,
            patch("ui.capture_worker.calculate_statistics") as recalculate,
        ):
            self.edit_settings(QDialogButtonBox.StandardButton.Apply, port_threshold=21)
            self.assertFalse(window.alerts_view.settings_button.isEnabled())
            window.capture_worker.run()
            window.on_loading_finished()
            self.assertEqual([alert["rule"] for alert in window.alert_records], ["syn_activity"])
            self.assertIsNone(window.evidence_alert_index)
            self.assertEqual(window.dashboard.metric_labels["alert_count"].text(), "1")
            self.assertEqual(window.tabs.tabText(window.alerts_tab_index), "Alerts (1)")
            self.edit_settings(QDialogButtonBox.StandardButton.Apply, restore=True)
            window.capture_worker.run()
            window.on_loading_finished()
            read.assert_not_called()
            recalculate.assert_not_called()
        self.assertEqual(window.detection_settings, DEFAULT_SETTINGS)
        self.assertEqual(len(window.alert_records), 2)
        self.assertIs(window.capture_statistics, statistics)
        self.assertIs(window.packet_records, records)

    def test_reanalysis_failure_and_late_cancellation_preserve_settings(self):
        window = self.window
        previous_alerts = []
        window.on_capture_loaded("previous.pcap", self.records, previous_alerts, self.statistics)
        with patch.object(CaptureWorker, "start"):
            self.edit_settings(QDialogButtonBox.StandardButton.Apply, port_threshold=1)
            with patch("ui.main_window.QMessageBox.warning"):
                window.on_capture_failed("Analysis failed")
            window.on_loading_finished()
            self.assertEqual(window.detection_settings, DEFAULT_SETTINGS)
            self.edit_settings(QDialogButtonBox.StandardButton.Apply, port_threshold=1)
            window.cancel_loading()
            window.on_alerts_updated([{}])
            window.on_loading_finished()
        self.assertIs(window.alert_records, previous_alerts)
        self.assertEqual(window.detection_settings, DEFAULT_SETTINGS)
        self.assertTrue(window.alerts_view.settings_button.isEnabled())


if __name__ == "__main__":
    unittest.main()
