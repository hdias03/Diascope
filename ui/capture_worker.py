import logging
from threading import Event

from PySide6.QtCore import QThread, Signal
from scapy.error import Scapy_Exception

from core.app_logging import diagnostic_hint
from core.detectors import detect_port_scans, detect_syn_activity
from core.parser import CaptureLimitError, parse_pcap
from core.processing import CaptureCancelled, check_cancellation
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

    # O progresso descreve a etapa e os pacotes lidos, sem estimar uma percentagem.
    progress = Signal(str, int)
    cancelled = Signal()

    def __init__(self, file_path, parent=None):
        super().__init__(parent)
        self.file_path = file_path
        # Event permite pedir cancelamento mesmo antes de a thread começar.
        self._cancel_event = Event()

    def cancel(self):
        self._cancel_event.set()

    def _report_progress(self, stage, packet_count):
        check_cancellation(self._cancel_event.is_set)
        self.progress.emit(stage, packet_count)

    # QThread chama este método na nova thread quando usamos start().
    def run(self):
        try:
            packet_records = parse_pcap(
                self.file_path,
                progress_callback=lambda count: self._report_progress("Reading capture", count),
                cancel_requested=self._cancel_event.is_set,
            )
            packet_count = len(packet_records)

            # Executa as duas regras sobre a captura completa.
            self._report_progress("Detecting port scans", packet_count)
            alerts = detect_port_scans(
                packet_records, cancel_requested=self._cancel_event.is_set,
            )

            # extend acrescenta cada alerta SYN à mesma lista.
            self._report_progress("Detecting SYN activity", packet_count)
            alerts.extend(
                detect_syn_activity(packet_records, cancel_requested=self._cancel_event.is_set)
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
            self._report_progress("Calculating statistics", packet_count)
            statistics = calculate_statistics(
                packet_records, cancel_requested=self._cancel_event.is_set,
            )

            # Calcula os rankings sobre a captura completa.
            self._report_progress("Calculating rankings", packet_count)
            rankings = calculate_traffic_rankings(
                packet_records, cancel_requested=self._cancel_event.is_set,
            )

            # Junta as duas listas ao dicionário enviado para a interface.
            statistics.update(rankings)
            check_cancellation(self._cancel_event.is_set)

        # Cancelar é uma decisão do utilizador, não um erro da captura.
        except CaptureCancelled:
            self.cancelled.emit()

        # Comunica erros esperados de acesso ou leitura da captura.
        except (OSError, Scapy_Exception, EOFError, CaptureLimitError) as error:
            if self._cancel_event.is_set():
                self.cancelled.emit()
            else:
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
