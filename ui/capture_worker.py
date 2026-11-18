import logging

from PySide6.QtCore import QThread, Signal
from scapy.error import Scapy_Exception

from core.app_logging import diagnostic_hint
from core.detectors import detect_port_scans, detect_syn_activity
from core.parser import CaptureLimitError, parse_pcap
from core.statistics import (
    calculate_statistics,
    calculate_traffic_rankings,
)


logger = logging.getLogger(__name__)


# Executa a leitura e a análise da captura fora da thread da interface.
class CaptureWorker(QThread):
    # Envia o caminho, os pacotes, os alertas e as estatísticas.
    loaded = Signal(str, object, object, object)

    # Envia uma mensagem quando a leitura falha.
    failed = Signal(str)

    def __init__(self, file_path, parent=None):
        super().__init__(parent)
        self.file_path = file_path

    # QThread chama este método na nova thread quando usamos start().
    def run(self):
        try:
            packet_records = parse_pcap(self.file_path)

            # Executa as duas regras sobre a captura completa.
            alerts = detect_port_scans(packet_records)

            # extend acrescenta cada alerta SYN à mesma lista.
            alerts.extend(
                detect_syn_activity(packet_records)
            )

            # Ordena pelo instante em que cada regra ultrapassou o limite.
            alerts.sort(
                key=lambda alert: (
                    alert["end_timestamp"],
                    alert["source_ip"],
                    alert["destination_ip"],
                    alert["rule"],
                )
            )

            # Calcula as estatísticas na mesma tarefa em segundo plano.
            statistics = calculate_statistics(packet_records)

            # Calcula os rankings sobre a captura completa.
            rankings = calculate_traffic_rankings(packet_records)

            # Junta as duas listas ao dicionário enviado para a interface.
            statistics.update(rankings)

        # Comunica erros esperados de acesso ou leitura da captura.
        except (OSError, Scapy_Exception, EOFError, CaptureLimitError) as error:
            self.failed.emit(str(error))

        # Regista erros inesperados no ficheiro de diagnóstico e informa a interface.
        except Exception:
            logger.exception("Unexpected error while loading capture")
            self.failed.emit(
                "An unexpected error occurred.\n\n" + diagnostic_hint()
            )

        else:
            self.loaded.emit(
                self.file_path,
                packet_records,
                alerts,
                statistics,
            )
