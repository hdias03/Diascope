# Usa o framework de testes nativo do Python e diretórios temporários.
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

# Constrói pacotes controlados e escreve capturas temporárias sem enviar tráfego.
from scapy.all import ARP, IP, TCP, UDP, Ether, Raw, wrpcap
from scapy.error import Scapy_Exception
from scapy.utils import PcapNgWriter, PcapWriter

from core.parser import extract_packet_info, parse_pcap


# Agrupa os testes que verificam a extração de pacotes e a leitura de capturas.
class ParserTests(unittest.TestCase):
    # Cria dados de teste novos e uma pasta temporária antes de cada teste.
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_directory.cleanup)
        self.temp_path = Path(self.temp_directory.name)

        # Usa endereços Ethernet explícitos para evitar resolução de endereços.
        ethernet = Ether(
            src="02:00:00:00:00:01",
            dst="02:00:00:00:00:02",
        )

        # Constrói um pacote UDP com um timestamp conhecido e quatro bytes de payload.
        self.udp_packet = (
            ethernet.copy()
            / IP(src="192.0.2.10", dst="192.0.2.20")
            / UDP(sport=53000, dport=53)
            / Raw(load=b"test")
        )
        self.udp_packet.time = 1700000000.25

        # Constrói um pacote TCP SYN sem payload.
        self.tcp_packet = (
            ethernet.copy()
            / IP(src="192.0.2.20", dst="192.0.2.10")
            / TCP(sport=49157, dport=80, flags="S")
        )
        self.tcp_packet.time = 1700000000.50

    # Verifica os campos extraídos comparando-os com valores UDP conhecidos.
    def test_extract_udp_fields(self):
        result = extract_packet_info(self.udp_packet)

        self.assertEqual(result["source_ip"], "192.0.2.10")
        self.assertEqual(result["destination_ip"], "192.0.2.20")
        self.assertEqual(result["transport_protocol"], "UDP")
        self.assertEqual(result["source_port"], 53000)
        self.assertEqual(result["destination_port"], 53)
        self.assertIsNone(result["tcp_flags"])
        self.assertAlmostEqual(result["timestamp"], 1700000000.25)

        # Ethernet (14) + IPv4 (20) + UDP (8) + payload (4).
        self.assertEqual(result["length_bytes"], 46)

    # Verifica as portas TCP e distingue SYN de SYN+ACK.
    def test_extract_tcp_fields_and_flags(self):
        for flags, expected_value in [("S", 2), ("SA", 18)]:
            with self.subTest(flags=flags):
                packet = self.tcp_packet.copy()
                packet[TCP].flags = flags

                result = extract_packet_info(packet)

                self.assertEqual(result["source_ip"], "192.0.2.20")
                self.assertEqual(result["destination_ip"], "192.0.2.10")
                self.assertEqual(result["transport_protocol"], "TCP")
                self.assertEqual(result["source_port"], 49157)
                self.assertEqual(result["destination_port"], 80)
                self.assertEqual(result["tcp_flags"], expected_value)

                # Ethernet (14) + IPv4 (20) + TCP (20), sem opções.
                self.assertEqual(result["length_bytes"], 54)

    # Garante que um pacote sem IPv4, TCP ou UDP não provoca um erro.
    def test_extract_arp_keeps_unavailable_fields_as_none(self):
        packet = Ether() / ARP()

        result = extract_packet_info(packet)

        for field in (
            "source_ip",
            "destination_ip",
            "transport_protocol",
            "source_port",
            "destination_port",
            "tcp_flags",
        ):
            with self.subTest(field=field):
                self.assertIsNone(result[field])

    # Verifica o processo completo desde um ficheiro PCAP real até aos registos extraídos.
    def test_parse_capture_preserves_packet_order(self):
        capture_path = self.temp_path / "mixed.pcap"
        wrpcap(str(capture_path), [self.udp_packet, self.tcp_packet])

        results = parse_pcap(str(capture_path))

        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["transport_protocol"], "UDP")
        self.assertEqual(results[1]["transport_protocol"], "TCP")
        self.assertEqual(results[0]["source_port"], 53000)
        self.assertEqual(results[1]["source_port"], 49157)
        self.assertEqual(results[0]["length_bytes"], 46)
        self.assertEqual(results[1]["length_bytes"], 54)
        self.assertAlmostEqual(results[0]["timestamp"], 1700000000.25)
        self.assertAlmostEqual(results[1]["timestamp"], 1700000000.50)

    # Arranca o Python de ambas as formas para detetar erros de importação no terminal.
    def test_cli_reads_capture_as_script_and_module(self):
        capture_path = self.temp_path / "cli.pcap"
        wrpcap(str(capture_path), [self.udp_packet])
        project_root = Path(__file__).resolve().parents[1]
        for entry_point in (["core/parser.py"], ["-m", "core.parser"]):
            with self.subTest(entry_point=entry_point):
                result = subprocess.run(
                    [sys.executable, "-B", *entry_point, str(capture_path), "--packet", "1"],
                    cwd=project_root, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Total packets: 1", result.stdout)
                self.assertIn("'source_port': 53000", result.stdout)

    # Garante que quem chama a função consegue distinguir um ficheiro inexistente de outros erros.
    def test_missing_capture_raises_file_not_found(self):
        missing_path = self.temp_path / "missing.pcap"

        with self.assertRaises(FileNotFoundError):
            parse_pcap(str(missing_path))

    # Uma captura com cabeçalho válido e sem pacotes continua a ser aceite.
    def test_empty_capture_returns_empty_list(self):
        capture_path = self.temp_path / "empty.pcap"
        with PcapWriter(str(capture_path), linktype=1) as writer:
            writer.write_header(None)

        self.assertEqual(parse_pcap(capture_path), [])

    # Mantém a deteção automática de PCAPNG que o leitor anterior já oferecia.
    def test_parse_pcapng_preserves_packet_fields(self):
        capture_path = self.temp_path / "mixed.pcapng"
        with PcapNgWriter(str(capture_path)) as writer:
            writer.write([self.udp_packet, self.tcp_packet])

        self.assertEqual(
            parse_pcap(capture_path),
            [extract_packet_info(self.udp_packet), extract_packet_info(self.tcp_packet)],
        )

    # Confirma que a extração começa antes de o leitor chegar ao fim da captura.
    def test_extracts_packets_before_reading_entire_capture(self):
        capture_path = self.temp_path / "streamed.pcap"
        wrpcap(str(capture_path), [self.udp_packet, self.tcp_packet])
        positions = []

        with open(capture_path, "rb") as capture_file:
            def extract_and_record_position(packet):
                positions.append(capture_file.tell())
                return extract_packet_info(packet)

            with (
                patch("core.parser.open", return_value=capture_file),
                patch("core.parser.extract_packet_info", side_effect=extract_and_record_position),
            ):
                results = parse_pcap(capture_path)

            self.assertTrue(capture_file.closed)

        self.assertEqual(len(results), 2)
        self.assertLess(positions[0], capture_path.stat().st_size)
        self.assertEqual(positions[1], capture_path.stat().st_size)

    # Fecha o ficheiro também quando a extração falha a meio da leitura.
    def test_extraction_failure_closes_capture(self):
        capture_path = self.temp_path / "failure.pcap"
        wrpcap(str(capture_path), [self.udp_packet, self.tcp_packet])

        with open(capture_path, "rb") as capture_file:
            with (
                patch("core.parser.open", return_value=capture_file),
                patch("core.parser.extract_packet_info", side_effect=RuntimeError("Extraction failed")),
            ):
                with self.assertRaisesRegex(RuntimeError, "Extraction failed"):
                    parse_pcap(capture_path)

            self.assertTrue(capture_file.closed)

    # Garante que um ficheiro de texto é rejeitado mesmo quando a extensão é .pcap.
    def test_invalid_capture_raises_scapy_exception(self):
        invalid_path = self.temp_path / "invalid.pcap"
        invalid_path.write_bytes(b"This is not a packet capture.")

        with self.assertRaises(Scapy_Exception):
            parse_pcap(str(invalid_path))


# Permite executar este módulo de testes diretamente.
if __name__ == "__main__":
    unittest.main()
