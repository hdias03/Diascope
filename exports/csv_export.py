import csv
import json


# Define os nomes e a ordem das colunas do ficheiro exportado.
PACKET_COLUMNS = (
    "packet_number",
    "timestamp",
    "length_bytes",
    "source_ip",
    "destination_ip",
    "transport_protocol",
    "source_port",
    "destination_port",
    "tcp_flags",
)


# Rule-specific fields are empty for alerts from other rules.
ALERT_COLUMNS = (
    "alert_number",
    "rule",
    "title",
    "severity",
    "source_ip",
    "destination_ip",
    "start_timestamp",
    "end_timestamp",
    "window_seconds",
    "packet_count",
    "port_threshold",
    "unique_port_count",
    "destination_ports",
    "syn_threshold",
    "syn_count",
    "packet_numbers",
    "rst_threshold",
)


# Exporta os registos recebidos e devolve a quantidade de pacotes escritos.
def export_packets_csv(file_path, packet_records, *, packet_numbers=None):
    # A evidência usa números do PCAP, mesmo quando existem lacunas entre eles.
    if packet_numbers is None:
        packet_numbers = range(1, len(packet_records) + 1)
    # newline="" evita linhas vazias adicionais no Windows.
    # utf-8-sig ajuda programas como o Excel a reconhecer a codificação.
    with open(
        file_path,
        "w",
        encoding="utf-8-sig",
        newline="",
    ) as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=PACKET_COLUMNS,
        )

        # Escreve os nomes das colunas mesmo quando não existem pacotes.
        writer.writeheader()

        for packet_number in packet_numbers:
            packet = packet_records[packet_number - 1]
            # Mantém a numeração e a ordem dos registos recebidos.
            row = {
                "packet_number": packet_number,
            }

            # Exporta apenas os campos definidos, sem modificar o registo original.
            for field in PACKET_COLUMNS[1:]:
                row[field] = packet.get(field)

            # O módulo csv escreve None como uma célula vazia.
            writer.writerow(row)

    return len(packet_numbers)


# Exporta todos os alertas recebidos, incluindo a evidência usada na deteção.
def export_alerts_csv(file_path, alert_records):
    with open(file_path, "w", encoding="utf-8-sig", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=ALERT_COLUMNS)
        writer.writeheader()

        for alert_number, alert in enumerate(alert_records, start=1):
            row = {"alert_number": alert_number}

            for field in ALERT_COLUMNS[1:]:
                row[field] = alert.get(field)

            # Guarda listas como JSON numa única célula, preservando ordem e valores.
            # Exemplo: [1, 2, 3]. O módulo csv trata das aspas necessárias.
            for field in ("destination_ports", "packet_numbers"):
                if row[field] is not None:
                    row[field] = json.dumps(row[field])

            writer.writerow(row)

    return len(alert_records)
