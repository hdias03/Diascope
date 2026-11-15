import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from PySide6.QtWidgets import QApplication
from scapy.all import Ether, IP, UDP, wrpcap
from scapy.utils import PcapNgWriter

from core.parser import CaptureLimitError, parse_pcap, run_cli
from core.statistics import calculate_statistics, calculate_traffic_rankings
from ui.capture_worker import CaptureWorker
from ui.main_window import MainWindow


class CaptureLimitTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.capture_path = Path(directory.name) / "capture.pcap"
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.0.2.1", dst="192.0.2.2")
            / UDP(sport=1234, dport=53)
        )
        wrpcap(str(self.capture_path), [packet, packet, packet])

    # Usa limites pequenos com ficheiros reais para testar a fronteira sem gerar milhões de pacotes.
    def test_exact_file_size_limit_is_accepted(self):
        with patch("core.parser.MAX_CAPTURE_BYTES", self.capture_path.stat().st_size):
            self.assertEqual(len(parse_pcap(self.capture_path)), 3)

    # O ficheiro deve ser fechado e rejeitado antes de criar o leitor Scapy.
    def test_oversized_file_is_rejected_before_parsing(self):
        with open(self.capture_path, "rb") as capture_file:
            with (
                patch("core.parser.open", return_value=capture_file),
                patch("core.parser.MAX_CAPTURE_BYTES", self.capture_path.stat().st_size - 1),
                patch("core.parser.PcapReader") as reader,
            ):
                with self.assertRaisesRegex(CaptureLimitError, "file size limit"):
                    parse_pcap(self.capture_path)
                reader.assert_not_called()
            self.assertTrue(capture_file.closed)

    def test_exact_packet_limit_is_accepted(self):
        with patch("core.parser.MAX_CAPTURE_PACKETS", 3):
            self.assertEqual(len(parse_pcap(self.capture_path)), 3)

    # A exceção impede devolver os primeiros registos como se fossem a captura completa.
    def test_excess_packet_rejects_capture_and_closes_file(self):
        with open(self.capture_path, "rb") as capture_file:
            with (
                patch("core.parser.open", return_value=capture_file),
                patch("core.parser.MAX_CAPTURE_PACKETS", 2),
            ):
                with self.assertRaisesRegex(CaptureLimitError, "2 packet limit"):
                    parse_pcap(self.capture_path)
            self.assertTrue(capture_file.closed)

    # O mesmo limite aplica-se a PCAPNG, sem depender da extensão do ficheiro.
    def test_pcapng_obeys_packet_limit(self):
        capture_path = self.capture_path.with_suffix(".pcapng")
        packet = Ether() / IP() / UDP()
        with PcapNgWriter(str(capture_path)) as writer:
            writer.write([packet, packet])
        with patch("core.parser.MAX_CAPTURE_PACKETS", 1):
            with self.assertRaises(CaptureLimitError):
                parse_pcap(capture_path)

    # A linha de comandos apresenta uma mensagem curta, sem traceback.
    def test_cli_reports_limit_and_failure_exit_code(self):
        output = io.StringIO()
        with (
            patch("sys.argv", ["parser", str(self.capture_path)]),
            patch("core.parser.MAX_CAPTURE_PACKETS", 2),
            redirect_stderr(output),
        ):
            self.assertEqual(run_cli(), 1)
        self.assertIn("2 packet limit", output.getvalue())
        self.assertNotIn("Traceback", output.getvalue())

    # O worker comunica uma falha esperada, sem executar deteções sobre dados parciais.
    def test_worker_emits_failure_without_partial_results(self):
        worker = CaptureWorker(str(self.capture_path))
        failures = []
        results = []
        worker.failed.connect(failures.append)
        worker.loaded.connect(lambda *args: results.append(args))
        with (
            patch("core.parser.MAX_CAPTURE_PACKETS", 2),
            patch("ui.capture_worker.detect_port_scans") as detector,
        ):
            worker.run()
        detector.assert_not_called()
        self.assertEqual(results, [])
        self.assertEqual(len(failures), 1)
        self.assertIn("2 packet limit", failures[0])


class CaptureLimitWindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([
            "capture-limit-tests", "-platform", "offscreen",
        ])

    # Uma falha de carregamento mantém a captura anterior e permite voltar a abrir/exportar.
    def test_limit_failure_preserves_previous_capture(self):
        window = MainWindow()
        self.addCleanup(window.deleteLater)
        records = [dict(
            timestamp=1.0, length_bytes=42, source_ip="192.0.2.1",
            destination_ip="192.0.2.2", transport_protocol="UDP",
            source_port=1234, destination_port=53, tcp_flags=None,
        )]
        statistics = calculate_statistics(records)
        statistics.update(calculate_traffic_rankings(records))
        window.on_capture_loaded("previous.pcap", records, [], statistics)
        worker = CaptureWorker("oversized.pcap")
        window.capture_worker = worker
        worker.failed.connect(window.on_capture_failed)
        worker.loaded.connect(window.on_capture_loaded)
        with (
            patch("ui.capture_worker.parse_pcap", side_effect=CaptureLimitError("Packet limit exceeded")),
            patch("ui.main_window.QMessageBox.warning") as warning,
        ):
            worker.run()
            window.on_loading_finished()
        self.assertIn("Packet limit exceeded", warning.call_args.args[2])
        self.assertIs(window.packet_records, records)
        self.assertEqual(window.capture_path, Path("previous.pcap"))
        self.assertEqual(window.traffic_view.packet_model.rowCount(), 1)
        self.assertTrue(window.open_button.isEnabled())
        self.assertTrue(window.export_packets_button.isEnabled())
        self.assertIsNone(window.capture_worker)


if __name__ == "__main__":
    unittest.main()
