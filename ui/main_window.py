from functools import partial
from pathlib import Path

from PySide6.QtCore import QSignalBlocker, Qt, QTimer, Slot
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from exports.csv_export import export_alerts_csv, export_packets_csv
from ui.alerts_view import AlertsView
from ui.capture_worker import CaptureWorker
from ui.dashboard import Dashboard
from ui.traffic_view import TrafficView
from ui.theme import APPLICATION_STYLE


# Coordena os controlos da janela, a leitura da captura e a apresentação.
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("Diascope")
        self.resize(1200, 760)
        self.setMinimumSize(800, 560)
        self.setStyleSheet(APPLICATION_STYLE)

        # Guarda os registos originais para funcionalidades futuras.
        self.packet_records = []

        # Guarda os alertas da captura completa.
        self.alert_records = []
        self.evidence_alert_index = None

        # None distingue a ausência de captura de uma captura vazia.
        self.capture_statistics = None

        # Guarda a origem da captura para sugerir o nome do CSV.
        self.capture_path = None

        # Mantém a tarefa acessível enquanto a thread está em execução.
        self.capture_worker = None
        self._cancel_requested = False

        self.open_button = QPushButton("Open PCAP")
        self.open_button.setObjectName("OpenCapture")

        # Só permite exportar depois de carregar uma captura.
        self.export_packets_button = QPushButton("Export packets CSV")
        self.export_packets_button.setEnabled(False)
        self.export_packets_button.setToolTip(
            "Export all packets from the loaded capture. "
            "Traffic filters do not affect this export."
        )

        self.export_alerts_button = QPushButton("Export alerts CSV")
        self.export_alerts_button.setEnabled(False)
        self.export_alerts_button.setToolTip(
            "Export all alerts and their evidence from the loaded capture. "
            "Traffic filters do not affect this export."
        )

        self.file_label = QLabel("No capture loaded")
        self.file_label.setTextFormat(Qt.TextFormat.PlainText)
        self.file_label.setWordWrap(True)
        self.packet_count_label = QLabel("Packets: 0 / 0")

        self.traffic_view = TrafficView()
        self.alerts_view = AlertsView()
        self.dashboard = Dashboard()

        # Permite procurar um endereço IP exato na origem ou no destino.
        self.ip_filter_input = QLineEdit()
        self.ip_filter_input.setPlaceholderText(
            "Exact source or destination IP"
        )
        self.ip_filter_input.setClearButtonEnabled(True)

        # Limita as opções aos protocolos que o parser já distingue.
        self.transport_filter_input = QComboBox()
        self.transport_filter_input.addItems(
            ["All", "TCP", "UDP", "Unclassified"]
        )

        # Usa -1 como opção especial, mantendo 0 como uma porta distinta.
        self.port_filter_input = QSpinBox()
        self.port_filter_input.setRange(-1, 65535)
        self.port_filter_input.setSpecialValueText("Any")
        self.port_filter_input.setValue(-1)

        # A identidade da aplicação fica no cabeçalho, disponível em todos os separadores.
        header = QFrame()
        header.setObjectName("AppHeader")
        controls_layout = QHBoxLayout(header)
        controls_layout.setContentsMargins(22, 12, 22, 12)
        controls_layout.setSpacing(12)
        logo = QPixmap(str(Path(__file__).resolve().parents[1] / "assets" / "Diascope_logoprincipal.png"))
        if not logo.isNull():
            logo_label = QLabel()
            logo_label.setPixmap(logo.scaled(48, 48, Qt.AspectRatioMode.KeepAspectRatio,
                                             Qt.TransformationMode.SmoothTransformation))
            controls_layout.addWidget(logo_label)
        identity = QVBoxLayout()
        identity.setSpacing(2)
        brand = QLabel("DIASCOPE")
        brand.setObjectName("BrandTitle")
        subtitle = QLabel("NETWORK ANALYSIS")
        subtitle.setObjectName("BrandSubtitle")
        identity.addWidget(brand)
        identity.addWidget(subtitle)
        controls_layout.addLayout(identity)
        controls_layout.addStretch()
        controls_layout.addWidget(self.open_button)
        controls_layout.addWidget(self.export_packets_button)
        controls_layout.addWidget(self.export_alerts_button)

        # Uma linha própria evita apertar os botões do cabeçalho em janelas pequenas.
        self.loading_panel = QWidget()
        loading_layout = QHBoxLayout(self.loading_panel)
        loading_layout.setContentsMargins(22, 6, 22, 6)
        self.loading_label = QLabel()
        self.loading_label.setTextFormat(Qt.TextFormat.PlainText)
        self.loading_label.setWordWrap(True)
        self.loading_indicator = QProgressBar()
        self.loading_indicator.setRange(0, 0)
        self.loading_indicator.setTextVisible(False)
        self.loading_indicator.setFixedWidth(100)
        self.loading_indicator.setAccessibleName("Capture analysis in progress")
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.clicked.connect(self.cancel_loading)
        loading_layout.addWidget(self.loading_label, 1)
        loading_layout.addWidget(self.loading_indicator)
        loading_layout.addWidget(self.cancel_button)
        self.loading_panel.hide()

        # Nas vistas de detalhe, mantém o ficheiro e a contagem filtrada visíveis.
        self.capture_context = QWidget()
        context_layout = QHBoxLayout(self.capture_context)
        context_layout.setContentsMargins(22, 6, 22, 6)
        context_layout.addWidget(self.file_label, 1)
        context_layout.addWidget(self.packet_count_label)
        self.capture_context.hide()

        # Organiza os filtros numa linha separada dos controlos de abertura.
        filters_layout = QHBoxLayout()
        filters_layout.addWidget(QLabel("IP:"))
        filters_layout.addWidget(self.ip_filter_input, 1)
        filters_layout.addWidget(QLabel("Transport:"))
        filters_layout.addWidget(self.transport_filter_input)
        filters_layout.addWidget(QLabel("Port:"))
        filters_layout.addWidget(self.port_filter_input)

        # Mantém os filtros dentro do separador de tráfego.
        traffic_page = QWidget()
        traffic_layout = QVBoxLayout(traffic_page)
        traffic_layout.setContentsMargins(26, 18, 26, 18)
        traffic_layout.setSpacing(12)
        traffic_heading = QLabel("TRAFFIC / PACKET INSPECTION")
        traffic_heading.setObjectName("Eyebrow")
        traffic_layout.addWidget(traffic_heading)
        self.evidence_panel = QWidget()
        evidence_layout = QHBoxLayout(self.evidence_panel)
        evidence_layout.setContentsMargins(0, 0, 0, 0)
        self.evidence_label = QLabel()
        self.evidence_label.setTextFormat(Qt.TextFormat.PlainText)
        self.evidence_label.setWordWrap(True)
        evidence_layout.addWidget(self.evidence_label, 1)
        self.export_evidence_button = QPushButton("Export evidence CSV")
        self.export_evidence_button.setToolTip("Export every packet in this alert’s evidence.")
        self.export_evidence_button.clicked.connect(self.export_evidence)
        evidence_layout.addWidget(self.export_evidence_button)
        self.show_all_button = QPushButton("Show all packets")
        self.show_all_button.clicked.connect(self.show_all_packets)
        evidence_layout.addWidget(self.show_all_button)
        self.evidence_panel.hide()
        traffic_layout.addWidget(self.evidence_panel)
        traffic_layout.addLayout(filters_layout)
        traffic_layout.addWidget(self.traffic_view)

        # Separa o resumo, a consulta de pacotes e a consulta de alertas.
        self.tabs = QTabWidget()

        # Mostra primeiro o resumo geral da captura.
        self.tabs.addTab(
            self.dashboard,
            "Overview",
        )

        self.traffic_tab_index = self.tabs.addTab(
            traffic_page,
            "Traffic",
        )

        # Guarda o índice para atualizar a contagem no título.
        self.alerts_tab_index = self.tabs.addTab(
            self.alerts_view,
            "Alerts (0)",
        )
        self.dashboard.evidence_requested.connect(self.show_alert_evidence)
        self.alerts_view.packets_requested.connect(self.show_alert_packets)
        self.tabs.currentChanged.connect(lambda index: self.capture_context.setVisible(index != 0))

        # Os controlos de abertura e exportação ficam acima dos separadores.
        main_layout = QVBoxLayout()
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        main_layout.addWidget(header)
        main_layout.addWidget(self.loading_panel)
        main_layout.addWidget(self.capture_context)
        main_layout.addWidget(self.tabs)

        # QMainWindow recebe um widget central que contém o layout.
        central_widget = QWidget()
        central_widget.setObjectName("AppContent")
        central_widget.setLayout(main_layout)
        self.setCentralWidget(central_widget)

        # Liga o clique no botão ao método responsável por abrir a captura.
        self.open_button.clicked.connect(
            self.open_capture
        )

        # Liga o botão à escolha do destino e gravação do CSV.
        self.export_packets_button.clicked.connect(
            self.export_packets
        )
        self.export_alerts_button.clicked.connect(
            self.export_alerts
        )

        # Atualiza as linhas visíveis sempre que um dos filtros muda.
        # Agrupa as teclas de um endereço numa só pesquisa. Enter aplica-o de imediato.
        self.ip_filter_timer = QTimer(self)
        self.ip_filter_timer.setSingleShot(True)
        self.ip_filter_timer.setInterval(250)
        self.ip_filter_timer.timeout.connect(self.apply_filters)
        self.ip_filter_input.textChanged.connect(self.schedule_ip_filter)
        self.ip_filter_input.returnPressed.connect(self.apply_filters)

        self.transport_filter_input.currentTextChanged.connect(
            self.apply_filters
        )

        self.port_filter_input.valueChanged.connect(
            self.apply_filters
        )

        self.statusBar().showMessage("Ready")

    # O resumo apresenta o primeiro alerta na mesma ordem da tabela de evidência.
    @Slot()
    def show_alert_evidence(self):
        if not self.alert_records:
            return
        self.tabs.setCurrentIndex(self.alerts_tab_index)
        self.alerts_view.select_alert(0)

    @Slot(int)
    def show_alert_packets(self, index):
        alert = self.alert_records[index]
        self.evidence_alert_index = index
        self._set_packet_scope(alert["packet_numbers"])
        self.evidence_label.setText(
            f"Alert {index + 1} · {alert['title']} · "
            f"{alert['source_ip']} → {alert['destination_ip']}"
        )
        self.evidence_panel.show()
        self.tabs.setCurrentIndex(self.traffic_tab_index)
        self.traffic_view.table.setFocus()

    @Slot()
    def show_all_packets(self):
        self.evidence_alert_index = None
        self._set_packet_scope(None)
        self.evidence_panel.hide()
        self.traffic_view.table.setFocus()

    # Ao mudar de conjunto, limpa os filtros sem recalcular a tabela três vezes.
    def _set_packet_scope(self, packet_numbers):
        self.ip_filter_timer.stop()
        with (
            QSignalBlocker(self.ip_filter_input),
            QSignalBlocker(self.transport_filter_input),
            QSignalBlocker(self.port_filter_input),
        ):
            self.ip_filter_input.clear()
            self.transport_filter_input.setCurrentText("All")
            self.port_filter_input.setValue(-1)
        count = self.traffic_view.packet_model.set_evidence_packets(packet_numbers)
        self._update_packet_count(count)

    # Permite escolher uma captura e inicia a leitura em segundo plano.
    def open_capture(self):
        # Evita iniciar outra leitura enquanto existe uma tarefa pendente.
        if self.capture_worker is not None:
            return

        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Open capture",
            "",
            "PCAP files (*.pcap);;All files (*)",
        )

        # Cancelar a seleção mantém a captura atual.
        if not file_path:
            return

        self._cancel_requested = False
        self.cancel_button.setEnabled(True)
        self.cancel_button.setText("Cancel")
        self.loading_label.setText("Reading capture · 0 packets read")
        self.loading_panel.show()

        # Mostra o estado de carregamento e impede pedidos simultâneos.
        self.open_button.setEnabled(False)

        # Impede exportações enquanto a captura está a ser substituída.
        self.export_packets_button.setEnabled(False)
        self.export_alerts_button.setEnabled(False)

        self.export_evidence_button.setEnabled(False)
        self.open_button.setText("Loading...")

        self.statusBar().showMessage(
            f"Loading {Path(file_path).name}..."
        )

        # Cria a tarefa e liga os seus resultados aos métodos da janela.
        self.capture_worker = CaptureWorker(
            file_path,
            self,
        )

        self.capture_worker.loaded.connect(
            self.on_capture_loaded
        )

        self.capture_worker.failed.connect(
            self.on_capture_failed
        )
        self.capture_worker.progress.connect(self.on_loading_progress)
        self.capture_worker.cancelled.connect(self.on_capture_cancelled)

        # finished é emitido pelo QThread, quer a leitura tenha sucesso ou falhe.
        self.capture_worker.finished.connect(
            self.on_loading_finished
        )

        # Agenda a libertação do objeto Qt depois de a thread terminar.
        self.capture_worker.finished.connect(
            self.capture_worker.deleteLater
        )

        # Inicia a nova thread; chamar run() diretamente não faria isso.
        self.capture_worker.start()

    # O pedido é cooperativo: nunca força a destruição de uma thread em execução.
    @Slot()
    def cancel_loading(self):
        if self.capture_worker is None or self._cancel_requested:
            return
        self._cancel_requested = True
        self.capture_worker.cancel()
        self.cancel_button.setEnabled(False)
        self.cancel_button.setText("Cancelling...")
        self.loading_label.setText("Cancelling · waiting for the current operation to finish")
        self.statusBar().showMessage("Cancelling capture analysis...")

    @Slot(str, int)
    def on_loading_progress(self, stage, packet_count):
        # Sinais já na fila não devem substituir a indicação de cancelamento.
        if self.capture_worker is None or self._cancel_requested:
            return
        self.loading_label.setText(f"{stage} · {packet_count:,} packets read")

    @Slot()
    def on_capture_cancelled(self):
        self.statusBar().showMessage(
            "Loading cancelled — previous capture kept"
            if self.capture_path is not None else "Loading cancelled — no capture loaded"
        )

    @Slot(str)
    def schedule_ip_filter(self, text):
        if text:
            self.ip_filter_timer.start()
        else:
            self.apply_filters()

    # Aplica os filtros atuais e apresenta a contagem visível e total.
    @Slot()
    def apply_filters(self):
        self.ip_filter_timer.stop()
        visible_count = self.traffic_view.apply_filters(
            self.ip_filter_input.text().strip(),
            self.transport_filter_input.currentText(),
            self.port_filter_input.value(),
        )

        self._update_packet_count(visible_count)

    def _update_packet_count(self, visible_count):
        self.packet_count_label.setText(
            f"Packets: {visible_count} / {len(self.packet_records)}"
        )

    # Recebe os resultados completos na thread da interface.
    @Slot(str, object, object, object)
    def on_capture_loaded(
        self,
        file_path,
        packet_records,
        alerts,
        statistics,
    ):
        # Cobre o clique em Cancel após o worker emitir o resultado, mas antes de o Qt o entregar.
        if self._cancel_requested:
            self.on_capture_cancelled()
            return
        # A partir daqui os resultados completos são apresentados numa única atualização.
        self.cancel_button.setEnabled(False)
        self.packet_records = packet_records
        self.alert_records = alerts
        self.capture_statistics = statistics
        self.capture_path = Path(file_path)
        self.evidence_alert_index = None
        self.evidence_panel.hide()

        # Atualiza as três vistas com resultados da mesma captura.
        self.traffic_view.display_packets(
            self.packet_records
        )

        self.alerts_view.display_alerts(
            self.alert_records
        )

        self.dashboard.display_statistics(
            self.capture_statistics,
            len(self.alert_records),
        )
        self.dashboard.display_capture(file_path, self.alert_records)

        self.file_label.setText(
            Path(file_path).name
        )

        self.file_label.setToolTip(
            file_path
        )

        # Os filtros afetam o tráfego visível, sem alterar os alertas.
        self.apply_filters()

        self.tabs.setTabText(
            self.alerts_tab_index,
            f"Alerts ({len(self.alert_records)})",
        )

        self.statusBar().showMessage(
            f"Capture loaded — {len(self.alert_records)} alert(s)"
        )

    # Apresenta a falha sem substituir os dados da captura anterior.
    @Slot(str)
    def on_capture_failed(self, message):
        if self._cancel_requested:
            self.on_capture_cancelled()
            return
        self.statusBar().showMessage(
            "Capture could not be loaded"
        )

        QMessageBox.warning(
            self,
            "Unable to open capture",
            f"The capture could not be loaded.\n\n{message}",
        )

    # Repõe os controlos depois de a thread terminar.
    @Slot()
    def on_loading_finished(self):
        if self._cancel_requested:
            self.on_capture_cancelled()
        self.capture_worker = None
        self._cancel_requested = False
        self.loading_panel.hide()
        self.export_evidence_button.setEnabled(True)
        self.open_button.setText(
            "Open PCAP"
        )
        self.open_button.setEnabled(
            True
        )

        # Uma captura vazia também pode ser exportada: produz apenas o cabeçalho.
        self.export_packets_button.setEnabled(
            self.capture_path is not None
        )
        self.export_alerts_button.setEnabled(
            self.capture_path is not None
        )

    # Exporta a captura completa para um destino escolhido pelo utilizador.
    @Slot()
    def export_packets(self):
        self._export_csv("packet", self.packet_records, export_packets_csv)

    # Inclui todos os alertas, independentemente dos filtros de tráfego.
    @Slot()
    def export_alerts(self):
        self._export_csv("alert", self.alert_records, export_alerts_csv)

    @Slot()
    def export_evidence(self):
        index = self.evidence_alert_index
        if index is None or self.capture_worker is not None:
            return
        # As linhas visíveis podem ter outros filtros. O CSV refere-se ao alerta completo.
        alert = self.alert_records[index]
        writer = partial(export_packets_csv, packet_numbers=sorted(alert["packet_numbers"]))
        self._export_csv("packet", self.packet_records, writer,
                         filename_suffix=f"alert_{index + 1}_{alert['rule']}_evidence")

    # Partilha o diálogo e as proteções entre as duas exportações.
    def _export_csv(self, record_name, records, export_function, *, filename_suffix=None):
        # Protege também chamadas diretas ao método.
        if self.capture_path is None or self.capture_worker is not None:
            return

        dialog = QFileDialog(self, f"Export {record_name}s")
        dialog.setAcceptMode(QFileDialog.AcceptMode.AcceptSave)
        dialog.setFileMode(QFileDialog.FileMode.AnyFile)
        dialog.setNameFilter("CSV files (*.csv)")

        # Acrescenta a extensão quando o utilizador escreve apenas o nome.
        dialog.setDefaultSuffix("csv")

        # Exemplo: 2.pcap sugere 2_packets.csv ou 2_alerts.csv.
        suffix = filename_suffix or f"{record_name}s"
        dialog.selectFile(f"{self.capture_path.stem}_{suffix}.csv")

        try:
            # Cancelar termina sem gravar ficheiros.
            if not dialog.exec():
                return

            export_path = Path(dialog.selectedFiles()[0])

        finally:
            # Liberta o diálogo quando terminar a interação.
            dialog.deleteLater()

        try:
            # Impede que a exportação substitua a captura original.
            same_capture = (
                export_path.resolve()
                == self.capture_path.resolve()
            )

            # Reconhece também caminhos diferentes para o mesmo ficheiro existente.
            if (
                not same_capture
                and export_path.exists()
                and self.capture_path.exists()
            ):
                same_capture = export_path.samefile(
                    self.capture_path
                )

            if same_capture:
                QMessageBox.warning(
                    self,
                    "Invalid export destination",
                    "Choose a different file. "
                    "The original capture cannot be overwritten.",
                )
                return

            # Usa os registos completos, independentemente das linhas visíveis.
            exported_count = export_function(
                export_path,
                records,
            )

        except OSError as error:
            self.statusBar().showMessage(
                f"{record_name.capitalize()} export failed"
            )

            QMessageBox.warning(
                self,
                f"Unable to export {record_name}s",
                f"The CSV file could not be saved.\n\n{error}",
            )

        else:
            self.statusBar().showMessage(
                f"Exported {exported_count} {record_name}(s) "
                f"to {export_path.name}"
            )

            QMessageBox.information(
                self,
                "Export complete",
                f"Exported {exported_count} {record_name}(s).\n\n"
                f"{export_path}",
            )

    # Evita destruir a janela enquanto a tarefa ainda está pendente.
    def closeEvent(self, event):
        if self.capture_worker is not None:
            event.ignore()

            QMessageBox.information(
                self,
                "Capture loading",
                "Wait for loading to finish, or click Cancel and wait "
                "for cancellation before closing Diascope.",
            )

            return

        super().closeEvent(event)
