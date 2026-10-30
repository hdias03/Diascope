from collections import Counter, defaultdict, deque


# Deteta muitos contactos com portas diferentes do mesmo destino.
def detect_port_scans(
    packet_records,
    port_threshold=20,
    window_seconds=10.0,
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
    indexed_packets = sorted(
        enumerate(packet_records, start=1),
        key=lambda item: item[1]["timestamp"],
    )

    for packet_number, packet in indexed_packets:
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

    return alerts