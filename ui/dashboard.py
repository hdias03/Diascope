from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)


# Apresenta um resumo da captura completa.
class Dashboard(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)

        main_layout = QVBoxLayout(self)

        # Organiza o logótipo e a identificação da aplicação lado a lado.
        header_layout = QHBoxLayout()

        # Este ficheiro está dentro de ui/, por isso parents[1]
        # corresponde à pasta principal do projeto.
        project_directory = Path(__file__).resolve().parents[1]
        logo_path = (
            project_directory
            / "assets"
            / "Diascope_logoprincipal.png"
        )

        logo_pixmap = QPixmap(str(logo_path))

        # Mostra a imagem apenas se o Qt conseguir carregá-la.
        if not logo_pixmap.isNull():
            logo_label = QLabel()
            logo_label.setPixmap(
                logo_pixmap.scaled(
                    112,
                    112,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                )
            )
            header_layout.addWidget(logo_label)

        # Agrupa o nome e a descrição numa coluna.
        identity_layout = QVBoxLayout()

        title_label = QLabel("Diascope")

        # Parte da fonte atual para respeitar o estilo do sistema.
        title_font = title_label.font()
        title_font.setPointSize(20)
        title_font.setBold(True)
        title_label.setFont(title_font)

        subtitle_label = QLabel(
            "Network traffic analysis and threat detection"
        )
        subtitle_label.setWordWrap(True)

        identity_layout.addWidget(title_label)
        identity_layout.addWidget(subtitle_label)

        header_layout.addLayout(identity_layout, 1)
        main_layout.addLayout(header_layout)

        # Explica que os filtros do separador Traffic não alteram este resumo.
        description = QLabel(
            "Summary of the full capture. Traffic filters do not "
            "change these values."
        )
        description.setWordWrap(True)
        main_layout.addWidget(description)

        # Associa cada campo interno ao respetivo nome apresentado.
        metric_names = {
            "total_packets": "Total packets:",
            "total_bytes": "Captured bytes:",
            "duration_seconds": "Duration (s):",
            "observed_ip_count": "Observed IPv4 addresses:",
            "alert_count": "Alerts:",
        }

        self.metric_labels = {}
        metrics_layout = QFormLayout()

        for field, title in metric_names.items():
            # O travessão indica que ainda não foi carregada uma captura.
            value_label = QLabel("—")
            self.metric_labels[field] = value_label
            metrics_layout.addRow(title, value_label)

        main_layout.addLayout(metrics_layout)

        # Um endereço observado não corresponde necessariamente a um dispositivo.
        self.metric_labels["observed_ip_count"].setToolTip(
            "Distinct source and destination IPv4 addresses, including "
            "special addresses such as broadcast. This is not a device count."
        )

        main_layout.addWidget(QLabel("Packets by transport protocol"))

        self.protocol_table = QTableWidget()
        self.protocol_table.setColumnCount(2)
        self.protocol_table.setHorizontalHeaderLabels(
            ["Transport", "Packets"]
        )

        self.protocol_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.protocol_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.protocol_table.verticalHeader().setVisible(False)
        self.protocol_table.setAlternatingRowColors(True)
        self.protocol_table.horizontalHeader().setStretchLastSection(True)

        main_layout.addWidget(self.protocol_table)

        # Coloca os dois rankings lado a lado.
        rankings_layout = QHBoxLayout()

        source_layout = QVBoxLayout()
        source_layout.addWidget(
            QLabel("Top 5 source IPv4 addresses by captured bytes")
        )

        self.source_table = self._create_ranking_table(
            ["Source IP", "Packets", "Captured bytes"]
        )
        source_layout.addWidget(self.source_table)

        port_layout = QVBoxLayout()
        port_layout.addWidget(
            QLabel("Top 5 destination ports by packet count")
        )

        self.port_table = self._create_ranking_table(
            ["Transport", "Destination port", "Packets"]
        )
        port_layout.addWidget(self.port_table)

        # Dá o mesmo espaço horizontal às duas tabelas.
        rankings_layout.addLayout(source_layout, 1)
        rankings_layout.addLayout(port_layout, 1)

        main_layout.addLayout(rankings_layout)

    # Atualiza o resumo com os resultados calculados fora da interface.
    def display_statistics(self, statistics, alert_count):
        values = {
            "total_packets": str(statistics["total_packets"]),
            "total_bytes": str(statistics["total_bytes"]),
            "duration_seconds": (
                f"{statistics['duration_seconds']:.6f}"
            ),
            "observed_ip_count": str(statistics["observed_ip_count"]),
            "alert_count": str(alert_count),
        }

        for field, text in values.items():
            self.metric_labels[field].setText(text)

        # Ordena por quantidade decrescente e usa o nome para desempatar.
        protocol_counts = sorted(
            statistics["transport_counts"].items(),
            key=lambda item: (-item[1], item[0]),
        )

        # Limpa também os resultados da captura anterior.
        self.protocol_table.clearContents()
        self.protocol_table.setRowCount(len(protocol_counts))

        for row_index, (protocol, count) in enumerate(protocol_counts):
            self.protocol_table.setItem(
                row_index,
                0,
                QTableWidgetItem(protocol),
            )
            self.protocol_table.setItem(
                row_index,
                1,
                QTableWidgetItem(str(count)),
            )

        self.protocol_table.resizeColumnsToContents()

        # Converte os registos em linhas, mantendo a ordem calculada.
        source_rows = [
            (
                record["source_ip"],
                record["packet_count"],
                record["total_bytes"],
            )
            for record in statistics["top_sources"]
        ]

        port_rows = [
            (
                record["transport_protocol"],
                record["destination_port"],
                record["packet_count"],
            )
            for record in statistics["top_destination_ports"]
        ]

        self._fill_ranking_table(self.source_table, source_rows)
        self._fill_ranking_table(self.port_table, port_rows)

    # Cria uma tabela de ranking com configuração comum.
    def _create_ranking_table(self, headers):
        table = QTableWidget()

        table.setColumnCount(len(headers))
        table.setHorizontalHeaderLabels(headers)

        table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        table.verticalHeader().setVisible(False)
        table.setAlternatingRowColors(True)
        table.horizontalHeader().setStretchLastSection(True)

        return table

    # Substitui todas as linhas, incluindo quando o novo ranking está vazio.
    def _fill_ranking_table(self, table, rows):
        table.clearContents()
        table.setRowCount(len(rows))

        for row_index, values in enumerate(rows):
            for column_index, value in enumerate(values):
                table.setItem(
                    row_index,
                    column_index,
                    QTableWidgetItem(str(value)),
                )

        table.resizeColumnsToContents()
