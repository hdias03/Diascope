import logging

from PySide6.QtCore import QThread, Signal
from scapy.error import Scapy_Exception

from core.detectors import detect_port_scans
from core.parser import parse_pcap


logger = logging.getLogger(__name__)


# Executa a leitura da captura fora da thread da interface.
class CaptureWorker(QThread):
    # Envia o caminho, os pacotes e os alertas depois da análise.
    loaded = Signal(str, object, object)

    # Envia uma mensagem quando a leitura falha.
    failed = Signal(str)

    def __init__(self, file_path, parent=None):
        super().__init__(parent)
        self.file_path = file_path

    # QThread chama este método na nova thread quando usamos start().
    def run(self):
        try:
            packet_records = parse_pcap(self.file_path)

            # Analisa todos os pacotes, independentemente dos filtros da tabela.
            alerts = detect_port_scans(packet_records)

        # Comunica erros esperados de acesso ou leitura da captura.
        except (OSError, Scapy_Exception, EOFError) as error:
            self.failed.emit(str(error))

        # Regista erros inesperados no terminal e informa a interface.
        except Exception:
            logger.exception("Unexpected error while loading capture")
            self.failed.emit(
                "An unexpected error occurred. Check the terminal for details."
            )

        else:
            self.loaded.emit(
                self.file_path,
                packet_records,
                alerts,
            )
