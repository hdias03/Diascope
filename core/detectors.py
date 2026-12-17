from collections import Counter, defaultdict, deque
from dataclasses import dataclass

from core.processing import check_cancellation


@dataclass(frozen=True)
class DetectionSettings:
    port_threshold: int = 20
    port_window_seconds: float = 10.0
    syn_threshold: int = 100
    syn_window_seconds: float = 10.0
    rst_threshold: int = 10
    rst_window_seconds: float = 1.0


DEFAULT_SETTINGS = DetectionSettings()


class PacketTimeline:
    def __init__(self, packet_records):
        self.numbered_packets = sorted(
            enumerate(packet_records, start=1),
            key=lambda item: item[1]["timestamp"],
        )


def _numbered_packets(packet_records):
    if isinstance(packet_records, PacketTimeline):
        return packet_records.numbered_packets
    return PacketTimeline(packet_records).numbered_packets


def detect_port_scans(
    packet_records,
    port_threshold=DEFAULT_SETTINGS.port_threshold,
    window_seconds=DEFAULT_SETTINGS.port_window_seconds,
    *,
    cancel_requested=None,
):
    if port_threshold < 1:
        raise ValueError("port_threshold must be at least 1.")

    if window_seconds <= 0:
        raise ValueError("window_seconds must be greater than zero.")

    alerts = []

    windows = defaultdict(deque)
    port_counts = defaultdict(Counter)

    alerted_pairs = set()

    check_cancellation(cancel_requested)
    indexed_packets = _numbered_packets(packet_records)

    for iteration, (packet_number, packet) in enumerate(indexed_packets):
        if iteration % 256 == 0:
            check_cancellation(cancel_requested)
        source_ip = packet["source_ip"]
        destination_ip = packet["destination_ip"]
        destination_port = packet["destination_port"]

        if (
            source_ip is None
            or destination_ip is None
            or destination_port is None
            or packet["transport_protocol"] not in ("TCP", "UDP")
        ):
            continue

        pair = (source_ip, destination_ip)

        if pair in alerted_pairs:
            continue

        timestamp = packet["timestamp"]
        window = windows[pair]
        counts = port_counts[pair]

        while window and timestamp - window[0][0] > window_seconds:
            _, old_port, _ = window.popleft()
            counts[old_port] -= 1

            if counts[old_port] == 0:
                del counts[old_port]

        window.append(
            (timestamp, destination_port, packet_number)
        )
        counts[destination_port] += 1

        if len(counts) > port_threshold:
            alerts.append(
                {
                    "rule": "port_scan",
                    "title": "Possible Port Scan",
                    "severity": "MEDIUM",
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "start_timestamp": window[0][0],
                    "end_timestamp": timestamp,
                    "window_seconds": window_seconds,
                    "port_threshold": port_threshold,
                    "unique_port_count": len(counts),
                    "packet_count": len(window),
                    "destination_ports": sorted(counts),
                    "packet_numbers": [
                        entry[2] for entry in window
                    ],
                }
            )

            alerted_pairs.add(pair)

    check_cancellation(cancel_requested)
    return alerts


def detect_syn_activity(
    packet_records,
    syn_threshold=DEFAULT_SETTINGS.syn_threshold,
    window_seconds=DEFAULT_SETTINGS.syn_window_seconds,
    *,
    cancel_requested=None,
):
    if syn_threshold < 1:
        raise ValueError("syn_threshold must be at least 1.")

    return [
        dict(evidence, rule="syn_activity", title="High SYN Activity",
             syn_threshold=syn_threshold, syn_count=evidence["packet_count"])
        for evidence in _tcp_flag_windows(packet_records, syn_threshold, window_seconds,
                                          0x12, 0x02, cancel_requested)
    ]


def detect_tcp_resets(
    packet_records,
    rst_threshold=DEFAULT_SETTINGS.rst_threshold,
    window_seconds=DEFAULT_SETTINGS.rst_window_seconds,
    *,
    cancel_requested=None,
):
    if rst_threshold < 1:
        raise ValueError("rst_threshold must be at least 1.")

    return [
        dict(evidence, rule="tcp_resets", title="Repeated TCP resets",
             rst_threshold=rst_threshold)
        for evidence in _tcp_flag_windows(packet_records, rst_threshold, window_seconds,
                                          0x04, 0x04, cancel_requested)
    ]


def _tcp_flag_windows(packet_records, threshold, window_seconds, mask, expected_flags,
                      cancel_requested):
    if window_seconds <= 0:
        raise ValueError("window_seconds must be greater than zero.")

    windows = defaultdict(deque)
    alerted_pairs = set()

    check_cancellation(cancel_requested)
    indexed_packets = _numbered_packets(packet_records)

    for iteration, (packet_number, packet) in enumerate(indexed_packets):
        if iteration % 256 == 0:
            check_cancellation(cancel_requested)
        source_ip = packet["source_ip"]
        destination_ip = packet["destination_ip"]
        flags = packet["tcp_flags"]

        if (
            packet["transport_protocol"] != "TCP"
            or source_ip is None
            or destination_ip is None
            or flags is None
        ):
            continue

        if (flags & mask) != expected_flags:
            continue

        pair = (source_ip, destination_ip)

        if pair in alerted_pairs:
            continue

        timestamp = packet["timestamp"]
        window = windows[pair]

        while window and timestamp - window[0][0] > window_seconds:
            window.popleft()

        window.append((timestamp, packet_number))

        if len(window) > threshold:
            alerted_pairs.add(pair)
            yield {
                "severity": "MEDIUM",
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "start_timestamp": window[0][0],
                "end_timestamp": timestamp,
                "window_seconds": window_seconds,
                "packet_count": len(window),
                "packet_numbers": [entry[1] for entry in window],
            }
            del windows[pair]

    check_cancellation(cancel_requested)
