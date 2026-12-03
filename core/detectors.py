from collections import Counter, defaultdict, deque
from dataclasses import dataclass

from core.processing import check_cancellation


# Cada análise usa uma cópia imutável dos limites escolhidos para a sessão.
@dataclass(frozen=True)
class DetectionSettings:
    port_threshold: int = 20
    port_window_seconds: float = 10.0
    syn_threshold: int = 100
    syn_window_seconds: float = 10.0
    rst_threshold: int = 10
    rst_window_seconds: float = 1.0


DEFAULT_SETTINGS = DetectionSettings()


# Deteta muitos contactos com portas diferentes do mesmo destino.
def detect_port_scans(
    packet_records,
    port_threshold=DEFAULT_SETTINGS.port_threshold,
    window_seconds=DEFAULT_SETTINGS.port_window_seconds,
    *,
    cancel_requested=None,
):
    # Impede configurações que não fazem sentido para esta regra.
    if port_threshold < 1:
        raise ValueError("port_threshold must be at least 1.")

    if window_seconds <= 0:
        raise ValueError("window_seconds must be greater than zero.")

    alerts = []

    # Cada par de IPs tem a sua fila de pacotes e contagem de portas.
    windows = defaultdict(deque)
    port_counts = defaultdict(Counter)

    # Nesta versão, cada par de IPs gera no máximo um alerta por captura.
    alerted_pairs = set()

    # Ordena por tempo sem alterar a lista original.
    # Guarda também o número original para localizar o pacote na tabela.
    check_cancellation(cancel_requested)
    indexed_packets = sorted(
        enumerate(packet_records, start=1),
        key=lambda item: item[1]["timestamp"],
    )

    for iteration, (packet_number, packet) in enumerate(indexed_packets):
        # Verifica também pacotes ignorados pela regra, sem consultar a cada campo.
        if iteration % 256 == 0:
            check_cancellation(cancel_requested)
        source_ip = packet["source_ip"]
        destination_ip = packet["destination_ip"]
        destination_port = packet["destination_port"]

        # Ignora registos sem os campos necessários para esta regra.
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

        # Retira os pacotes que já ficaram fora da janela temporal.
        # Um pacote exatamente a 10 segundos continua incluído.
        while window and timestamp - window[0][0] > window_seconds:
            _, old_port, _ = window.popleft()
            counts[old_port] -= 1

            # A porta só deixa de contar quando não restam pacotes dela.
            if counts[old_port] == 0:
                del counts[old_port]

        # Acrescenta o pacote atual à janela deste par de IPs.
        window.append(
            (timestamp, destination_port, packet_number)
        )
        counts[destination_port] += 1

        # As chaves do Counter representam as portas diferentes.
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


# Deteta um volume elevado de pacotes SYN sem ACK por par de IPs.
def detect_syn_activity(
    packet_records,
    syn_threshold=DEFAULT_SETTINGS.syn_threshold,
    window_seconds=DEFAULT_SETTINGS.syn_window_seconds,
    *,
    cancel_requested=None,
):
    if syn_threshold < 1:
        raise ValueError("syn_threshold must be at least 1.")

    # Match SYN (0x02) with ACK (0x10) clear.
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

    # Only the RST bit matters. RST and RST+ACK both count.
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

    # Each sender/receiver pair has an independent sliding window.
    windows = defaultdict(deque)
    alerted_pairs = set()

    # Ordena por tempo e preserva a numeração original dos pacotes.
    check_cancellation(cancel_requested)
    indexed_packets = sorted(
        enumerate(packet_records, start=1),
        key=lambda item: item[1]["timestamp"],
    )

    for iteration, (packet_number, packet) in enumerate(indexed_packets):
        if iteration % 256 == 0:
            check_cancellation(cancel_requested)
        source_ip = packet["source_ip"]
        destination_ip = packet["destination_ip"]
        flags = packet["tcp_flags"]

        # A regra só pode analisar TCP com IPs e flags disponíveis.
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

        # Mantém um único alerta desta regra por par e por captura.
        if pair in alerted_pairs:
            continue

        timestamp = packet["timestamp"]
        window = windows[pair]

        # A packet exactly on the time boundary still counts.
        while window and timestamp - window[0][0] > window_seconds:
            window.popleft()

        # Cada entrada guarda o instante e o número original do pacote.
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
