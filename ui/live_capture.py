from collections import deque
from threading import Event
from time import monotonic

from PySide6.QtCore import Signal
from scapy.config import conf
from scapy.interfaces import get_working_ifaces

from core.parser import extract_packet_info
from core.processing import check_cancellation
from ui.capture_worker import CaptureWorker


MAX_LIVE_PACKETS = 10_000
MAX_LIVE_SECONDS = 60


def capture_interfaces():
    # Keep the device identifier separate from the name shown in the picker.
    if not conf.use_pcap:
        raise OSError("Live capture on Windows requires Npcap. Check your Npcap installation.")
    return [(iface.name, iface.network_name) for iface in get_working_ifaces()]


class LiveCaptureWorker(CaptureWorker):
    preview = Signal(int, object)

    def __init__(self, name, device, parent=None, *, settings):
        super().__init__(name, parent, settings=settings)
        self.device = device
        self._stop_capture = Event()

    def stop_recording(self):
        # Stop keeps the session for analysis; Cancel discards it.
        self._stop_capture.set()

    def _read_records(self):
        records = []
        recent = deque(maxlen=5)
        check_cancellation(self._cancel_event.is_set)
        with conf.L2listen(iface=self.device, promisc=False) as listener:
            deadline = monotonic() + MAX_LIVE_SECONDS
            next_update = 0
            while len(records) < MAX_LIVE_PACKETS and not self._stop_capture.is_set():
                check_cancellation(self._cancel_event.is_set)
                now = monotonic()
                if now >= deadline:
                    break
                if now >= next_update:
                    self.preview.emit(len(records), list(recent))
                    next_update = now + 0.25
                # Poll with a timeout so a silent interface can still be stopped.
                if listener.select([listener], min(0.2, deadline - now)):
                    packet = listener.recv()
                    if packet is not None:
                        record = extract_packet_info(packet)
                        records.append(record)
                        recent.append(record)
        check_cancellation(self._cancel_event.is_set)
        self.preview.emit(len(records), list(recent))
        return records
