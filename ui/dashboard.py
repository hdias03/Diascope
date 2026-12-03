from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QAbstractItemView, QBoxLayout, QComboBox, QFrame, QGridLayout, QHeaderView, QHBoxLayout, QLayout,
    QLabel, QPushButton, QScrollArea, QSizePolicy, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from ui.traffic_charts import ProtocolChart, TimelineChart


# Apresenta a captura completa; a janela principal coordena a navegação.
class Dashboard(QScrollArea):
    evidence_requested = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setObjectName("OverviewScroll")
        self._compact = None
        self._metric_widgets = []
        self.mono_font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        content = QWidget()
        content.setObjectName("OverviewContent")
        self.setWidget(content)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(26, 18, 26, 18)
        layout.setSpacing(16)
        heading = QVBoxLayout()
        heading.setSpacing(5)
        heading.addWidget(self._label("CAPTURE / ANALYSIS", "Eyebrow"))
        self.capture_name = self._label("No capture loaded", "CaptureTitle")
        self.capture_name.setFont(self.mono_font)
        heading.addWidget(self.capture_name)
        self.capture_hint = self._label("Open a PCAP to begin your analysis.", "Muted")
        heading.addWidget(self.capture_hint)
        header = QHBoxLayout()
        header.addLayout(heading, 1)
        self.report_button = QPushButton("Export report PDF")
        self.report_button.setToolTip("Export the full capture summary, detection settings and alert evidence.")
        self.report_button.setEnabled(False)
        header.addWidget(self.report_button)
        layout.addLayout(header)

        # Uma faixa contínua substitui os cartões e mantém as métricas alinhadas.
        strip = QFrame()
        strip.setObjectName("MetricStrip")
        self.metrics_layout = QGridLayout(strip)
        # A grelha precisa de altura para duas filas na disposição compacta.
        self.metrics_layout.setVerticalSizeConstraint(QLayout.SizeConstraint.SetMinimumSize)
        self.metrics_layout.setContentsMargins(0, 12, 0, 12)
        self.metrics_layout.setHorizontalSpacing(18)
        self.metrics_layout.setVerticalSpacing(14)
        self.metric_labels = {}
        for field, title in (
            ("total_packets", "PACKETS"), ("total_bytes", "CAPTURED BYTES"),
            ("duration_seconds", "DURATION (s)"),
            ("observed_ip_count", "IPv4 ADDRESSES"), ("alert_count", "ALERTS"),
        ):
            metric = QWidget()
            metric_layout = QVBoxLayout(metric)
            metric_layout.setContentsMargins(0, 0, 0, 0)
            metric_layout.setSpacing(5)
            caption = self._label(title, "Eyebrow")
            caption.setWordWrap(False)
            metric_layout.addWidget(caption)
            value = self._label("—", "MetricValue")
            value.setWordWrap(False)
            value.setFont(self.mono_font)
            metric_layout.addWidget(value)
            self.metric_labels[field] = value
            self._metric_widgets.append(metric)
        self.metric_labels["observed_ip_count"].setToolTip(
            "Distinct source and destination IPv4 addresses, including broadcast. "
            "This is not a device count."
        )
        layout.addWidget(strip)

        self.body_layout = QBoxLayout(QBoxLayout.Direction.LeftToRight)
        self.body_layout.setSpacing(28)
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(24)
        self.source_table = self._create_table(["Source IP", "Packets", "Bytes"])
        self.port_table = self._create_table(["Port", "Transport", "Packets"])
        source_section, self.source_empty = self._section(
            "01   IPv4 addresses", "Top 5 by captured bytes", self.source_table,
        )
        self.host_direction = QComboBox()
        self.host_direction.setAccessibleName("IPv4 address ranking direction")
        self.host_direction.addItems(["Source", "Destination"])
        source_section.layout().insertWidget(2, self.host_direction, 0, Qt.AlignmentFlag.AlignLeft)
        self.host_rankings = {}
        self.host_direction.currentTextChanged.connect(self._display_host_ranking)
        port_section, self.port_empty = self._section(
            "02   Destination ports", "Top 5 by packet count", self.port_table,
        )
        left_layout.addWidget(source_section)
        left_layout.addWidget(port_section)
        left_layout.addStretch()
        aside = QWidget()
        aside_layout = QVBoxLayout(aside)
        aside_layout.setContentsMargins(0, 0, 0, 0)
        aside_layout.setSpacing(18)
        self.protocol_table = self._create_table(["Transport", "Packets"])
        protocol_section, self.protocol_empty = self._section(
            "Transport protocols", "Full capture", self.protocol_table,
        )
        aside_layout.addWidget(protocol_section)
        summary = QVBoxLayout()
        summary.setSpacing(10)
        summary.addWidget(self._label("Alert summary", "SectionTitle"))
        self.alert_position = self._label("No capture loaded", "Muted")
        summary.addWidget(self.alert_position)
        self.alert_frame = QFrame()
        self.alert_frame.setObjectName("AlertSummary")
        alert_layout = QVBoxLayout(self.alert_frame)
        alert_layout.setContentsMargins(12, 12, 12, 12)
        alert_layout.setSpacing(8)
        self.alert_severity = self._label("", "AlertSeverity")
        self.alert_title = self._label("No analysis yet", "SectionTitle")
        self.alert_pair = self._label("", "AlertPair")
        self.alert_pair.setFont(self.mono_font)
        self.alert_observation = self._label("Load a capture to see rule results.", "Muted")
        for label in (self.alert_severity, self.alert_title, self.alert_pair, self.alert_observation):
            alert_layout.addWidget(label)
        self.evidence_button = QPushButton("View evidence  →")
        self.evidence_button.setEnabled(False)
        self.evidence_button.clicked.connect(self.evidence_requested.emit)
        alert_layout.addWidget(self.evidence_button)
        summary.addWidget(self.alert_frame)
        aside_layout.addLayout(summary)
        aside_layout.addStretch()
        self.body_layout.addWidget(left, 2)
        self.body_layout.addWidget(aside, 1)
        layout.addLayout(self.body_layout)

        # Acrescenta os gráficos depois das tabelas, mantendo os valores exatos acessíveis.
        self.charts_layout = QBoxLayout(QBoxLayout.Direction.LeftToRight)
        self.charts_layout.setSpacing(28)
        self.protocol_chart = ProtocolChart()
        self.timeline_chart = TimelineChart()
        for title, chart in (
            ("03   Packets by transport", self.protocol_chart),
            ("04   Traffic over time", self.timeline_chart),
        ):
            section = QWidget()
            section_layout = QVBoxLayout(section)
            section_layout.setContentsMargins(0, 0, 0, 0)
            section_layout.setSpacing(5)
            section_layout.addWidget(self._label(title, "SectionTitle"))
            if chart is self.timeline_chart:
                self.timeline_hint = self._label("Captured bytes grouped by time interval", "Muted")
                section_layout.addWidget(self.timeline_hint)
            else:
                section_layout.addWidget(self._label("Full capture · includes unclassified packets", "Muted"))
            section_layout.addWidget(chart)
            self.charts_layout.addWidget(section, 1)
        layout.addLayout(self.charts_layout)
        layout.addStretch()
        layout.addWidget(self._label("Overview uses the full capture, independently of traffic filters.", "Muted"))
        self._set_alert_style(False)
        self._arrange_columns()

    # Os nomes de ficheiros e os campos de rede são texto, nunca HTML.
    def _label(self, text, name):
        label = QLabel(text)
        label.setObjectName(name)
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        label.setWordWrap(True)
        return label

    def _create_table(self, headers):
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setFont(self.mono_font)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setShowGrid(False)
        table.setWordWrap(False)
        table.setFrameShape(QFrame.Shape.NoFrame)
        table.verticalHeader().hide()
        table.verticalHeader().setDefaultSectionSize(34)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        table.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        table.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        table.setMinimumWidth(0)
        table.hide()
        return table

    def _section(self, title, subtitle, table):
        section = QWidget()
        box = QVBoxLayout(section)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(5)
        box.addWidget(self._label(title, "SectionTitle"))
        box.addWidget(self._label(subtitle, "Muted"))
        box.addWidget(table)
        empty = self._label("No capture loaded", "EmptyTable")
        box.addWidget(empty)
        return section, empty

    # Em janelas estreitas, usa uma coluna; o scroll evita cortar conteúdo na vertical.
    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._arrange_columns()

    def _arrange_columns(self):
        compact = self.viewport().width() < 880
        if compact == self._compact:
            return
        self._compact = compact
        columns = 3 if compact else 5
        for column in range(5):
            self.metrics_layout.setColumnStretch(column, 1 if column < columns else 0)
        for index, widget in enumerate(self._metric_widgets):
            self.metrics_layout.addWidget(widget, index // columns, index % columns)
        self.body_layout.setDirection(
            QBoxLayout.Direction.TopToBottom if compact else QBoxLayout.Direction.LeftToRight
        )
        self.charts_layout.setDirection(
            QBoxLayout.Direction.TopToBottom if compact else QBoxLayout.Direction.LeftToRight
        )

    def display_statistics(self, statistics, alert_count):
        values = {
            "total_packets": f"{statistics['total_packets']:,}",
            "total_bytes": f"{statistics['total_bytes']:,}",
            "duration_seconds": f"{statistics['duration_seconds']:.3f}",
            "observed_ip_count": str(statistics["observed_ip_count"]),
            "alert_count": str(alert_count),
        }
        for field, text in values.items():
            self.metric_labels[field].setText(text)
        self.metric_labels["duration_seconds"].setToolTip(
            f"{statistics['duration_seconds']:.6f} seconds"
        )
        self._fill_table(self.protocol_table, self.protocol_empty, sorted(
            statistics["transport_counts"].items(), key=lambda item: (-item[1], item[0]),
        ), "No packets in this capture.")
        self.host_rankings = {
            "Source": statistics["top_sources"], "Destination": statistics["top_destinations"],
        }
        self._display_host_ranking(self.host_direction.currentText())
        self._fill_table(self.port_table, self.port_empty, [
            (str(row["destination_port"]), row["transport_protocol"], row["packet_count"])
            for row in statistics["top_destination_ports"]
        ], "No TCP or UDP destination ports available.")
        self.protocol_chart.display_counts(statistics["transport_counts"])
        timeline = statistics["traffic_timeline"]
        self.timeline_chart.display_timeline(timeline)
        self.timeline_hint.setText(
            f"{timeline['bin_width_seconds']:.6g} s intervals · captured bytes, not bytes/s"
            if timeline["bytes_per_bin"] else "No packets in this capture."
        )
        self.timeline_hint.setToolTip(
            "Intervals start at the earliest packet. Empty intervals contain zero bytes. "
            "The final interval includes its right endpoint and may extend beyond the last packet."
        )

    def _display_host_ranking(self, direction):
        self.source_table.horizontalHeaderItem(0).setText(f"{direction} IP")
        if not self.host_rankings:
            return
        field = f"{direction.lower()}_ip"
        rows = [(host[field], host["packet_count"], host["total_bytes"])
                for host in self.host_rankings[direction]]
        self._fill_table(self.source_table, self.source_empty, rows,
                         f"No {direction.lower()} IPv4 addresses available.")

    def _fill_table(self, table, empty_label, rows, empty_text):
        table.clearContents()
        table.setRowCount(len(rows))
        for row_index, values in enumerate(rows):
            for column_index, value in enumerate(values):
                item = QTableWidgetItem(f"{value:,}" if isinstance(value, int) else str(value))
                item.setToolTip(item.text())
                if isinstance(value, int):
                    item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                    table.horizontalHeaderItem(column_index).setTextAlignment(
                        Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
                    )
                table.setItem(row_index, column_index, item)
        table.setFixedHeight(table.horizontalHeader().sizeHint().height() + len(rows) * 34 + 4)
        table.setVisible(bool(rows))
        empty_label.setText(empty_text)
        empty_label.setVisible(not rows)

    # Mostra o primeiro alerta da lista ordenada; a ligação abre essa mesma linha.
    def display_capture(self, file_path, alerts, *, live=False):
        self.capture_name.setText(str(file_path) if live else Path(file_path).name)
        self.capture_name.setToolTip(str(file_path))
        self.capture_hint.setText("Live capture · session complete" if live else "Offline capture · full capture loaded")
        self.display_detection_results(alerts)

    def display_detection_results(self, alerts):
        self.metric_labels["alert_count"].setText(str(len(alerts)))
        self.evidence_button.setEnabled(bool(alerts))
        self._set_alert_style(bool(alerts))
        if not alerts:
            self.alert_position.setText("0 alerts")
            self.alert_severity.clear()
            self.alert_title.setText("No alerts generated")
            self.alert_pair.clear()
            self.alert_observation.setText(
                "The configured rules did not trigger. This does not establish that the traffic is safe."
            )
            return
        alert = alerts[0]
        self.alert_position.setText(f"Showing first of {len(alerts)} alert(s)")
        self.alert_severity.setText(alert["severity"])
        self.alert_title.setText(alert["title"])
        self.alert_pair.setText(f"{alert['source_ip']}\n→ {alert['destination_ip']}")
        if alert["rule"] == "syn_activity":
            observation = f"{alert['syn_count']} SYN packets without ACK"
        elif alert["rule"] == "tcp_resets":
            observation = f"{alert['packet_count']} TCP packets with RST set"
        else:
            observation = f"{alert['unique_port_count']} unique destination ports"
        duration = alert["end_timestamp"] - alert["start_timestamp"]
        self.alert_observation.setText(f"{observation}\nObserved over {duration:.6f} s")

    def _set_alert_style(self, active):
        self.alert_frame.setProperty("hasAlert", active)
        self.alert_frame.style().unpolish(self.alert_frame)
        self.alert_frame.style().polish(self.alert_frame)
