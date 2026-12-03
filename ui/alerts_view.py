from PySide6.QtCore import QSignalBlocker, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)


# Apresenta os alertas e a evidência que levou à sua criação.
class AlertsView(QWidget):
    packets_requested = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)

        headers = [
            "Severity",
            "Alert",
            "Source IP",
            "Destination IP",
            "Packets",
            "Interval (s)",
        ]
        self.table = QTableWidget(0, len(headers))
        self.table.setObjectName("EvidenceTable")
        self.table.setHorizontalHeaderLabels(headers)
        self.table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.table.verticalHeader().setDefaultSectionSize(36)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)

        heading = QLabel("DETECTION / EVIDENCE")
        heading.setObjectName("Eyebrow")
        self.settings_button = QPushButton("Detection settings")
        heading_row = QHBoxLayout()
        heading_row.addWidget(heading, 1)
        heading_row.addWidget(self.settings_button)
        self.summary_label = QLabel("Open a capture to inspect detection results.")
        self.summary_label.setObjectName("Muted")
        self.summary_label.setWordWrap(True)
        self.detail_label = QLabel("Selected alert")
        self.detail_label.setObjectName("SectionTitle")
        self.evidence_text = QPlainTextEdit()
        self.evidence_text.setObjectName("AlertEvidence")
        self.evidence_text.setAccessibleName("Selected alert evidence")
        self.evidence_text.setReadOnly(True)
        self.evidence_text.setPlaceholderText("Select an alert to inspect its evidence.")

        detail_panel = QWidget()
        detail_layout = QVBoxLayout(detail_panel)
        detail_layout.setContentsMargins(0, 10, 0, 0)
        detail_header = QHBoxLayout()
        detail_header.addWidget(self.detail_label, 1)
        self.view_packets_button = QPushButton("View packets")
        self.view_packets_button.setEnabled(False)
        self.view_packets_button.clicked.connect(self._request_selected_packets)
        detail_header.addWidget(self.view_packets_button)
        detail_layout.addLayout(detail_header)
        detail_layout.addWidget(self.evidence_text)

        # O divisor permite reservar mais espaço para a lista ou para a evidência.
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self.table)
        splitter.addWidget(detail_panel)
        splitter.setSizes([240, 260])
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 18, 26, 18)
        layout.setSpacing(12)
        layout.addLayout(heading_row)
        layout.addWidget(self.summary_label)
        layout.addWidget(splitter, 1)
        self.table.itemSelectionChanged.connect(self._show_selected_evidence)

    # Guarda o texto uma vez por alerta; a seleção atualiza o painel acessível.
    def _show_selected_evidence(self):
        rows = self.table.selectionModel().selectedRows()
        self.view_packets_button.setEnabled(bool(rows))
        if not rows:
            self.detail_label.setText("Selected alert")
            self.evidence_text.clear()
            return
        row = rows[0].row()
        self.detail_label.setText(f"Evidence · alert {row + 1} of {self.table.rowCount()}")
        self.evidence_text.setPlainText(
            self.table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        )

    # Envia a linha selecionada; a janela já tem o alerta e os números originais.
    def _request_selected_packets(self):
        rows = self.table.selectionModel().selectedRows()
        if rows:
            self.packets_requested.emit(rows[0].row())

    # Usado também pelo botão de evidência do Overview.
    def select_alert(self, index):
        if 0 <= index < self.table.rowCount():
            self.table.setCurrentCell(index, 0)
            self.table.selectRow(index)
            self.table.scrollToItem(self.table.item(index, 0))
            self.table.setFocus()

    # Apresenta os campos comuns e a evidência específica de cada regra.
    def display_alerts(self, alerts):
        # Impede sinais intermédios de apresentarem dados da captura anterior.
        blocker = QSignalBlocker(self.table)
        self.table.clearContents()
        self.table.setRowCount(len(alerts))
        self.table.clearSelection()
        self.view_packets_button.setEnabled(False)
        self.evidence_text.clear()
        self.detail_label.setText("Selected alert")
        self.summary_label.setText(
            f"{len(alerts)} alert(s) from the full capture · select a row to inspect the evidence."
            if alerts else
            "No alerts generated. The configured rules did not trigger; "
            "this does not establish that the traffic is safe."
        )

        for row_index, alert in enumerate(alerts):
            # Mede o intervalo dos pacotes que justificaram este alerta.
            duration = (
                alert["end_timestamp"]
                - alert["start_timestamp"]
            )
            elapsed = f"{duration:.6f}".rstrip("0").rstrip(".")

            # O port scan conta portas de destino diferentes.
            if alert["rule"] == "port_scan":
                explanation = (
                    f"{alert['source_ip']} contacted {alert['unique_port_count']} different ports "
                    f"on {alert['destination_ip']} in {elapsed} s. The limit is "
                    f"{alert['port_threshold']} distinct ports in {alert['window_seconds']:g} s."
                )
                observation = (
                    f"{alert['unique_port_count']} unique destination ports"
                )

                threshold_text = (
                    f">{alert['port_threshold']} ports "
                    f"/ {alert['window_seconds']:g} s"
                )

                ports_text = ", ".join(
                    str(port)
                    for port in alert["destination_ports"]
                )

                rule_details = (
                    f"Destination ports: {ports_text}"
                )

            # A atividade SYN conta pacotes, mesmo que usem a mesma porta.
            elif alert["rule"] == "syn_activity":
                explanation = (
                    f"{alert['source_ip']} sent {alert['syn_count']} SYN packets without ACK "
                    f"to {alert['destination_ip']} in {elapsed} s. The limit is "
                    f"{alert['syn_threshold']} such packets in {alert['window_seconds']:g} s."
                )
                observation = (
                    f"{alert['syn_count']} SYN packets without ACK"
                )

                threshold_text = (
                    f">{alert['syn_threshold']} SYN packets "
                    f"/ {alert['window_seconds']:g} s"
                )

                rule_details = (
                    "Counted packets: SYN set and ACK unset.\n"
                    "Retransmissions are included; "
                    "this is not a count of distinct connections."
                )

            elif alert["rule"] == "tcp_resets":
                observation = f"{alert['packet_count']} TCP packets with RST set"
                explanation = (
                    f"{alert['source_ip']} sent {observation} "
                    f"to {alert['destination_ip']} in {elapsed} s."
                )
                threshold_text = f">{alert['rst_threshold']} resets / {alert['window_seconds']:g} s"
                rule_details = "Counted packets: RST set, including RST+ACK."

            # Torna explícito um tipo de alerta que ainda não sabemos apresentar.
            else:
                raise ValueError(
                    f"Unsupported alert rule: {alert['rule']}"
                )

            values = [
                alert["severity"],
                alert["title"],
                alert["source_ip"],
                alert["destination_ip"],
                alert["packet_count"],
                f"{duration:.6f}",
            ]

            # Permite localizar a evidência pelos números originais dos pacotes.
            packets_text = ", ".join(
                str(number)
                for number in alert["packet_numbers"]
            )

            evidence = (
                f"{explanation}\n\n"
                f"Rule: {alert['title']}\n"
                f"Severity: {alert['severity']}\n"
                f"Source IP: {alert['source_ip']}\n"
                f"Destination IP: {alert['destination_ip']}\n\n"
                f"Observation: {observation}\n"
                f"Threshold: {threshold_text}\n"
                f"Packet count: {alert['packet_count']}\n"
                f"Observed interval: {duration:.6f} s\n"
                f"Start timestamp: {alert['start_timestamp']:.6f}\n"
                f"End timestamp: {alert['end_timestamp']:.6f}\n"
                f"{rule_details}\n"
                f"Packet numbers: {packets_text}"
            )

            for column_index, value in enumerate(values):
                item = QTableWidgetItem(str(value))

                item.setToolTip(str(value))
                if column_index == 0:
                    item.setData(Qt.ItemDataRole.UserRole, evidence)
                if column_index >= 4:
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

                self.table.setItem(
                    row_index,
                    column_index,
                    item,
                )

        self.table.resizeColumnsToContents()
        blocker.unblock()
        if alerts:
            self.select_alert(0)
