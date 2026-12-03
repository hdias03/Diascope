import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from matplotlib import get_data_path
from PySide6.QtGui import QFontDatabase
from PySide6.QtPdf import QPdfDocument
from PySide6.QtWidgets import QApplication

from core.detectors import DEFAULT_SETTINGS
from core.statistics import calculate_statistics
from exports.pdf_report import export_report_pdf


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(["report-tests", "-platform", "offscreen"])
        # The Windows offscreen plugin starts without the system fonts.
        if not QFontDatabase.families():
            face = Path(get_data_path()) / "fonts/ttf/DejaVuSans.ttf"
            font_id = QFontDatabase.addApplicationFont(str(face))
            cls.addClassCleanup(QFontDatabase.removeApplicationFont, font_id)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "report.pdf"
        self.stats = calculate_statistics([])

    def read_pages(self):
        pdf = QPdfDocument()
        self.assertEqual(pdf.load(str(self.path)).value, 0)
        return [pdf.getAllText(page).text() for page in range(pdf.pageCount())]

    def test_empty_capture_uses_literal_source_and_current_settings(self):
        settings = replace(DEFAULT_SETTINGS, rst_threshold=30)
        export_report_pdf(self.path, "Live · Lab <A&B>", self.stats, settings, [])
        page, = self.read_pages()
        self.assertIn("Lab <A&B>", page)
        self.assertIn("More than 30 packets with RST set", page)
        self.assertIn("No alerts were generated", page)

    def test_all_evidence_survives_pagination(self):
        numbers = list(range(1, 2001))
        alert = dict(title="Repeated TCP resets", severity="MEDIUM", rule="tcp_resets",
                     source_ip="192.0.2.1", destination_ip="192.0.2.2", packet_count=len(numbers),
                     start_timestamp=0, end_timestamp=0.5, packet_numbers=numbers)
        self.stats["total_packets"] = len(numbers)
        export_report_pdf(self.path, "lab.pcap", self.stats, DEFAULT_SETTINGS, [alert])
        pages = self.read_pages()
        self.assertGreater(len(pages), 1)
        self.assertIn("1, 2, 3", pages[0])
        self.assertIn("1999, 2000", " ".join(pages[-1].split()))

    def test_failed_render_preserves_existing_destination(self):
        self.path.write_bytes(b"previous contents")
        with patch("exports.pdf_report.QTextDocument.print_", side_effect=OSError("Write failed")):
            with self.assertRaises(OSError):
                export_report_pdf(self.path, "lab.pcap", self.stats, DEFAULT_SETTINGS, [])
        self.assertEqual(self.path.read_bytes(), b"previous contents")
