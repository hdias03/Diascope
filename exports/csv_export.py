import csv
import json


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


def export_packets_csv(file_path, packet_records, *, packet_numbers=None):
    if packet_numbers is None:
        packet_numbers = range(1, len(packet_records) + 1)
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

        writer.writeheader()

        for packet_number in packet_numbers:
            packet = packet_records[packet_number - 1]
            row = {
                "packet_number": packet_number,
            }

            for field in PACKET_COLUMNS[1:]:
                row[field] = packet.get(field)

            writer.writerow(row)

    return len(packet_numbers)


def export_alerts_csv(file_path, alert_records):
    with open(file_path, "w", encoding="utf-8-sig", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=ALERT_COLUMNS)
        writer.writeheader()

        for alert_number, alert in enumerate(alert_records, start=1):
            row = {"alert_number": alert_number}

            for field in ALERT_COLUMNS[1:]:
                row[field] = alert.get(field)

            for field in ("destination_ports", "packet_numbers"):
                if row[field] is not None:
                    row[field] = json.dumps(row[field])

            writer.writerow(row)

    return len(alert_records)
