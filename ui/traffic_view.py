from PySide6.QtCore import QSignalBlocker, Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSpinBox,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from ui.traffic_model import TrafficModel


# Reúne a tabela e a navegação; a janela principal mantém a mesma ligação à vista.
class TrafficView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._has_packets = None
        self.packet_model = TrafficModel(self)
        self.table = QTableView(self)
        self.table.setObjectName("EvidenceTable")
        self.table.setModel(self.packet_model)

        # Mantém a tabela apenas de leitura e a seleção de linhas completas.
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.table.verticalHeader().setDefaultSectionSize(34)
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft)

        # Mede apenas uma amostra para definir a largura inicial das colunas.
        self.table.horizontalHeader().setResizeContentsPrecision(100)

        self.range_label = QLabel()
        self.range_label.setObjectName("Muted")
        self.range_label.setWordWrap(True)
        self.empty_label = QLabel("Open a capture to inspect its packets.")
        self.empty_label.setObjectName("EmptyTable")
        self.empty_label.setWordWrap(True)
        self.first_button = QPushButton("First")
        self.previous_button = QPushButton("Previous")
        self.page_input = QSpinBox()
        self.page_input.setAccessibleName("Page number")
        # Só muda de página quando o utilizador confirma o número que escreveu.
        self.page_input.setKeyboardTracking(False)
        self.page_total_label = QLabel()
        self.next_button = QPushButton("Next")
        self.last_button = QPushButton("Last")

        navigation = QHBoxLayout()
        navigation.addStretch()
        navigation.addWidget(self.first_button)
        navigation.addWidget(self.previous_button)
        navigation.addWidget(QLabel("Page:"))
        navigation.addWidget(self.page_input)
        navigation.addWidget(self.page_total_label)
        navigation.addWidget(self.next_button)
        navigation.addWidget(self.last_button)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        layout.addWidget(self.empty_label)
        layout.addWidget(self.table, 1)
        layout.addWidget(self.range_label)
        layout.addLayout(navigation)

        # O modelo usa índices a partir de zero; a interface mostra páginas a partir de um.
        self.first_button.clicked.connect(lambda: self.packet_model.set_page(0))
        self.previous_button.clicked.connect(
            lambda: self.packet_model.set_page(self.packet_model.page_index - 1)
        )
        self.next_button.clicked.connect(
            lambda: self.packet_model.set_page(self.packet_model.page_index + 1)
        )
        self.last_button.clicked.connect(
            lambda: self.packet_model.set_page(self.packet_model.page_count() - 1)
        )
        self.page_input.valueChanged.connect(
            lambda page: self.packet_model.set_page(page - 1)
        )
        self.packet_model.modelReset.connect(self._update_page_controls)
        self._update_page_controls()

    # Atualiza os botões e o intervalo apresentado após carregar, filtrar ou navegar.
    def _update_page_controls(self):
        model = self.packet_model
        count = model.filtered_count()
        pages = model.page_count()
        page = model.page_index

        # Evita que atualizar a caixa provoque outro pedido de mudança de página.
        with QSignalBlocker(self.page_input):
            self.page_input.setRange(1 if pages else 0, pages)
            self.page_input.setValue(page + 1 if pages else 0)
        self.page_input.setEnabled(pages > 0)
        self.page_total_label.setText(f"of {pages}")
        self.first_button.setEnabled(page > 0)
        self.previous_button.setEnabled(page > 0)
        self.next_button.setEnabled(page + 1 < pages)
        self.last_button.setEnabled(page + 1 < pages)

        if count:
            first = page * model.PAGE_SIZE + 1
            last = first + model.rowCount() - 1
            self.range_label.setText(
                f"Showing {first}-{last} of {count} matching packets"
            )
        else:
            self.range_label.setText("No matching packets")
        self.empty_label.setVisible(count == 0)
        self.table.scrollToTop()

    def display_packets(self, packet_records):
        self._has_packets = bool(len(packet_records))
        self.empty_label.setText("This capture contains no packets.")
        self.packet_model.set_packets(packet_records)
        self.table.resizeColumnsToContents()

        # Reserva larguras úteis sem percorrer a captura completa para medir células.
        samples = {1: "-999999.999999", 2: "255.255.255.255", 3: "255.255.255.255"}
        for column, sample in samples.items():
            width = self.table.fontMetrics().horizontalAdvance(sample) + 24
            self.table.setColumnWidth(column, max(self.table.columnWidth(column), width))

        # Reserva espaço para o número original do último pacote da captura completa.
        number_width = self.table.fontMetrics().horizontalAdvance(
            str(len(packet_records)),
        ) + 20
        self.table.setColumnWidth(0, max(self.table.columnWidth(0), number_width))

    # Devolve a contagem de todos os resultados, independentemente da página aberta.
    def apply_filters(self, ip_filter, transport_filter, port_filter):
        self.empty_label.setText(
            "No packets match these filters. Adjust the IP, transport or port to see other packets."
            if self._has_packets else (
                "Open a capture to inspect its packets." if self._has_packets is None
                else "This capture contains no packets."
            )
        )
        return self.packet_model.apply_filters(
            ip_filter, transport_filter, port_filter,
        )
