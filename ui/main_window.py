from pathlib import Path

from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from scapy.error import Scapy_Exception

from core.parser import parse_pcap
from ui.traffic_view import TrafficView


# Coordena os controlos da janela, a leitura da captura e a apresentação.
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("Diascope")
        self.resize(1200, 700)

        # Guarda os registos originais para funcionalidades futuras.
        self.packet_records = []

        self.open_button = QPushButton("Open PCAP")
        self.file_label = QLabel("No capture loaded")
        self.packet_count_label = QLabel("Packets: 0")
        self.traffic_view = TrafficView()

        # Organiza o botão, o nome do ficheiro e a contagem numa linha.
        controls_layout = QHBoxLayout()
        controls_layout.addWidget(self.open_button)
        controls_layout.addWidget(self.file_label)
        controls_layout.addStretch()
        controls_layout.addWidget(self.packet_count_label)

        # Coloca os controlos acima da tabela.
        main_layout = QVBoxLayout()
        main_layout.addLayout(controls_layout)
        main_layout.addWidget(self.traffic_view)

        # QMainWindow recebe um widget central que contém o layout.
        central_widget = QWidget()
        central_widget.setLayout(main_layout)
        self.setCentralWidget(central_widget)

        # Liga o clique no botão ao método responsável por abrir a captura.
        self.open_button.clicked.connect(self.open_capture)
        self.statusBar().showMessage("Ready")

    # Permite escolher uma captura e carrega os seus registos.
    def open_capture(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Open capture",
            "",
            "PCAP files (*.pcap);;All files (*)",
        )

        # Cancelar a seleção mantém a captura atual.
        if not file_path:
            return

        # Analisa primeiro; só substitui os dados atuais se a leitura funcionar.
        try:
            packet_records = parse_pcap(file_path)

        except (OSError, Scapy_Exception, EOFError) as error:
            QMessageBox.warning(
                self,
                "Unable to open capture",
                f"The capture could not be loaded.\n\n{error}",
            )
            return

        self.packet_records = packet_records
        self.traffic_view.display_packets(self.packet_records)

        # Atualiza a informação apresentada depois de carregar a captura.
        self.file_label.setText(Path(file_path).name)
        self.file_label.setToolTip(file_path)
        self.packet_count_label.setText(
            f"Packets: {len(self.packet_records)}"
        )
        self.statusBar().showMessage("Capture loaded")