import csv
import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from exports.csv_export import export_alerts_csv, export_packets_csv


class PacketCsvExportTests(unittest.TestCase):
    # Prepara um destino temporário e dois registos conhecidos.
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_directory.cleanup)

        self.temp_path = Path(self.temp_directory.name)
        self.export_path = self.temp_path / "packets.csv"

        self.packets = [
            {
                "timestamp": 1700000000.0,
                "length_bytes": 54,
                "source_ip": "192.0.2.10",
                "destination_ip": "192.0.2.20",
                "transport_protocol": "TCP",
                "source_port": 50000,
                "destination_port": 80,
                "tcp_flags": 2,
            },
            {
                "timestamp": 1700000001.0,
                "length_bytes": 42,
                "source_ip": None,
                "destination_ip": None,
                "transport_protocol": None,
                "source_port": None,
                "destination_port": None,
                "tcp_flags": None,
            },
        ]

    # Lê o CSV de volta para verificar o conteúdo efetivamente escrito.
    def read_export(self):
        with self.export_path.open(
            encoding="utf-8-sig",
            newline="",
        ) as csv_file:
            return list(csv.DictReader(csv_file))

    # Verifica valores, ordem dos pacotes e quantidade exportada.
    def test_export_preserves_values_and_order(self):
        exported_count = export_packets_csv(
            self.export_path,
            self.packets,
        )

        rows = self.read_export()

        self.assertEqual(exported_count, 2)
        self.assertEqual(len(rows), 2)
        self.assertEqual(
            [row["packet_number"] for row in rows],
            ["1", "2"],
        )
        self.assertEqual(
            rows[0],
            {
                "packet_number": "1",
                "timestamp": "1700000000.0",
                "length_bytes": "54",
                "source_ip": "192.0.2.10",
                "destination_ip": "192.0.2.20",
                "transport_protocol": "TCP",
                "source_port": "50000",
                "destination_port": "80",
                "tcp_flags": "2",
            },
        )
        self.assertEqual(rows[1]["timestamp"], "1700000001.0")

    # Uma captura vazia mantém o cabeçalho, sem criar linhas de dados.
    def test_empty_capture_writes_header(self):
        exported_count = export_packets_csv(
            self.export_path,
            [],
        )

        with self.export_path.open(
            encoding="utf-8-sig",
            newline="",
        ) as csv_file:
            rows = list(csv.reader(csv_file))

        self.assertEqual(exported_count, 0)
        self.assertEqual(
            rows,
            [
                [
                    "packet_number",
                    "timestamp",
                    "length_bytes",
                    "source_ip",
                    "destination_ip",
                    "transport_protocol",
                    "source_port",
                    "destination_port",
                    "tcp_flags",
                ]
            ],
        )

    # Campos indisponíveis ficam vazios, sem escrever o texto "None".
    def test_unavailable_fields_are_empty(self):
        export_packets_csv(
            self.export_path,
            self.packets,
        )

        row = self.read_export()[1]

        for field in (
            "source_ip",
            "destination_ip",
            "transport_protocol",
            "source_port",
            "destination_port",
            "tcp_flags",
        ):
            with self.subTest(field=field):
                self.assertEqual(row[field], "")

    # A exportação não acrescenta campos nem modifica os registos recebidos.
    def test_input_records_are_not_modified(self):
        original_packets = deepcopy(self.packets)

        export_packets_csv(
            self.export_path,
            self.packets,
        )

        self.assertEqual(self.packets, original_packets)

    # O modo de escrita substitui o conteúdo anterior em vez de acrescentar linhas.
    def test_existing_file_is_replaced(self):
        self.export_path.write_text(
            "Old content that must be replaced.",
            encoding="utf-8",
        )

        exported_count = export_packets_csv(
            self.export_path,
            self.packets[:1],
        )

        rows = self.read_export()

        self.assertEqual(exported_count, 1)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source_ip"], "192.0.2.10")

    # Deixa o erro chegar ao chamador quando o destino não existe.
    def test_missing_directory_raises_error(self):
        missing_path = self.temp_path / "missing" / "packets.csv"

        with self.assertRaises(FileNotFoundError):
            export_packets_csv(
                missing_path,
                self.packets,
            )


class AlertCsvExportTests(unittest.TestCase):
    # Usa as duas regras para verificar campos comuns e evidência específica.
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_directory.cleanup)
        self.export_path = Path(self.temp_directory.name) / "alerts.csv"
        common_fields = {
            "severity": "MEDIUM",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "start_timestamp": 1700000000.0,
            "end_timestamp": 1700000001.0,
            "window_seconds": 10.0,
        }
        self.alerts = [
            {
                **common_fields,
                "rule": "port_scan",
                "title": "Possible Port Scan",
                "packet_count": 3,
                "port_threshold": 2,
                "unique_port_count": 3,
                "destination_ports": [22, 80, 443],
                "packet_numbers": [5, 8, 11],
            },
            {
                **common_fields,
                "rule": "syn_activity",
                "title": "High SYN Activity",
                "packet_count": 4,
                "syn_threshold": 3,
                "syn_count": 4,
                "packet_numbers": [5, 8, 11, 12],
            },
        ]

    def read_export(self):
        with self.export_path.open(encoding="utf-8-sig", newline="") as csv_file:
            return list(csv.DictReader(csv_file))

    # Confirma a ordem e todos os campos comuns, sem renumerar os pacotes de origem.
    def test_mixed_alerts_preserve_values_and_evidence(self):
        count = export_alerts_csv(self.export_path, self.alerts)
        rows = self.read_export()

        self.assertEqual(count, 2)
        self.assertEqual(len(rows), 2)
        for number, (alert, row) in enumerate(zip(self.alerts, rows), start=1):
            with self.subTest(rule=alert["rule"]):
                self.assertEqual(row["alert_number"], str(number))
                for field, value in alert.items():
                    if isinstance(value, list):
                        self.assertEqual(json.loads(row[field]), value)
                    else:
                        self.assertEqual(row[field], str(value))

    # Cada regra deixa vazias as colunas que pertencem apenas à outra regra.
    def test_inapplicable_fields_are_empty(self):
        export_alerts_csv(self.export_path, self.alerts)
        scan, syn = self.read_export()
        for field in ("syn_threshold", "syn_count"):
            self.assertEqual(scan[field], "")
        for field in ("port_threshold", "unique_port_count", "destination_ports"):
            self.assertEqual(syn[field], "")

    # Sem alertas, o ficheiro continua a descrever o formato dos resultados.
    def test_no_alerts_writes_header_only(self):
        self.assertEqual(export_alerts_csv(self.export_path, []), 0)
        with self.export_path.open(encoding="utf-8-sig", newline="") as csv_file:
            rows = list(csv.reader(csv_file))
        self.assertEqual(rows, [[
            "alert_number", "rule", "title", "severity", "source_ip",
            "destination_ip", "start_timestamp", "end_timestamp", "window_seconds",
            "packet_count", "port_threshold", "unique_port_count",
            "destination_ports", "syn_threshold", "syn_count", "packet_numbers",
            "rst_threshold",
        ]])

    # As listas de evidência na memória continuam a ser listas após a exportação.
    def test_input_records_are_not_modified(self):
        original = deepcopy(self.alerts)
        export_alerts_csv(self.export_path, self.alerts)
        self.assertEqual(self.alerts, original)

    # Verifica a codificação e as aspas quando um texto contém vírgulas ou acentos.
    def test_text_with_accents_quotes_and_newlines_round_trips(self):
        self.alerts[0]["title"] = 'Deteção, "SYN"\nEvidence'
        export_alerts_csv(self.export_path, self.alerts[:1])
        self.assertEqual(self.read_export()[0]["title"], self.alerts[0]["title"])
        self.assertTrue(self.export_path.read_bytes().startswith(b"\xef\xbb\xbf"))

    def test_existing_file_is_replaced(self):
        self.export_path.write_text("Old content", encoding="utf-8")
        export_alerts_csv(self.export_path, self.alerts[:1])
        rows = self.read_export()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["rule"], "port_scan")

    # O chamador recebe os erros de escrita para os apresentar na interface.
    def test_missing_directory_raises_error(self):
        with self.assertRaises(FileNotFoundError):
            export_alerts_csv(self.export_path.parent / "missing" / "alerts.csv", self.alerts)


if __name__ == "__main__":
    unittest.main()
