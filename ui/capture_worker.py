import logging
from threading import Event

from PySide6.QtCore import QThread, Signal
from scapy.error import Scapy_Exception

from core.app_logging import diagnostic_hint
from core.detectors import (
    DEFAULT_SETTINGS, PacketTimeline, detect_port_scans, detect_syn_activity, detect_tcp_resets,
)
from core.parser import CaptureLimitError, parse_pcap
from core.processing import CaptureCancelled, check_cancellation
from core.statistics import (
    calculate_statistics,
    calculate_traffic_rankings,
)


logger = logging.getLogger(__name__)


class CaptureWorker(QThread):
    loaded = Signal(str, object, object, object)
    alerts_updated = Signal(object)

    failed = Signal(str)

    progress = Signal(str, int)
    cancelled = Signal()

    def __init__(self, file_path, parent=None, *, settings=DEFAULT_SETTINGS, packet_records=None):
        super().__init__(parent)
        self.file_path = file_path
        self.settings = settings
        self.packet_records = packet_records
        self._cancel_event = Event()

    def cancel(self):
        self._cancel_event.set()

    def _report_progress(self, stage, packet_count):
        check_cancellation(self._cancel_event.is_set)
        self.progress.emit(stage, packet_count)

    def _read_records(self):
        return parse_pcap(
            self.file_path,
            progress_callback=lambda count: self._report_progress("Reading capture", count),
            cancel_requested=self._cancel_event.is_set,
        )

    def _detect_alerts(self, packet_records):
        packet_count = len(packet_records)
        settings = self.settings
        cancelled = self._cancel_event.is_set

        self._report_progress("Detecting port scans", packet_count)
        check_cancellation(cancelled)
        timeline = PacketTimeline(packet_records)
        alerts = detect_port_scans(
            timeline, settings.port_threshold, settings.port_window_seconds,
            cancel_requested=cancelled,
        )

        self._report_progress("Detecting SYN activity", packet_count)
        alerts.extend(detect_syn_activity(
            timeline, settings.syn_threshold, settings.syn_window_seconds,
            cancel_requested=cancelled,
        ))

        self._report_progress("Detecting TCP resets", packet_count)
        alerts.extend(detect_tcp_resets(
            timeline, settings.rst_threshold, settings.rst_window_seconds,
            cancel_requested=cancelled,
        ))

        alerts.sort(key=lambda alert: (
            alert["end_timestamp"], alert["source_ip"], alert["destination_ip"], alert["rule"],
        ))
        return alerts

    def run(self):
        try:
            packet_records = self.packet_records
            if packet_records is None:
                packet_records = self._read_records()
            packet_count = len(packet_records)
            alerts = self._detect_alerts(packet_records)

            if self.packet_records is not None:
                check_cancellation(self._cancel_event.is_set)
                self.alerts_updated.emit(alerts)
                return

            self._report_progress("Calculating statistics", packet_count)
            statistics = calculate_statistics(
                packet_records, cancel_requested=self._cancel_event.is_set,
            )

            self._report_progress("Calculating rankings", packet_count)
            rankings = calculate_traffic_rankings(
                packet_records, cancel_requested=self._cancel_event.is_set,
            )

            statistics.update(rankings)
            check_cancellation(self._cancel_event.is_set)

        except CaptureCancelled:
            self.cancelled.emit()

        except (OSError, Scapy_Exception, EOFError, CaptureLimitError) as error:
            if self._cancel_event.is_set():
                self.cancelled.emit()
            else:
                self.failed.emit(str(error))

        except Exception:
            logger.exception("Unexpected error while loading capture")
            self.failed.emit(
                "An unexpected error occurred.\n\n" + diagnostic_hint()
            )

        else:
            self.loaded.emit(
                self.file_path,
                packet_records,
                alerts,
                statistics,
            )
