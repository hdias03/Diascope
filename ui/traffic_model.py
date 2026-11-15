from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt


# Fornece texto à tabela apenas quando o Qt pede uma célula.
class TrafficModel(QAbstractTableModel):
    PAGE_SIZE = 1000
    HEADERS = (
        "No.", "Time (s)", "Source IP", "Destination IP", "Transport",
        "Source port", "Destination port", "Bytes", "TCP flags",
    )
    FIELDS = (
        None, None, "source_ip", "destination_ip", "transport_protocol",
        "source_port", "destination_port", "length_bytes", "tcp_flags",
    )

    def __init__(self, parent=None):
        super().__init__(parent)
        self._packet_records = []

        # None significa mostrar tudo, sem criar uma lista extra de índices.
        self._visible_rows = None
        self.page_index = 0

    # Conta todos os resultados do filtro, não apenas os da página atual.
    def filtered_count(self):
        if self._visible_rows is None:
            return len(self._packet_records)
        return len(self._visible_rows)

    def page_count(self):
        return (self.filtered_count() + self.PAGE_SIZE - 1) // self.PAGE_SIZE

    # Uma tabela plana não tem linhas nem colunas dentro de outras células.
    def rowCount(self, parent=QModelIndex()):
        if parent.isValid():
            return 0
        remaining = self.filtered_count() - self.page_index * self.PAGE_SIZE
        return max(0, min(self.PAGE_SIZE, remaining))

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.HEADERS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if (
            role == Qt.ItemDataRole.DisplayRole
            and orientation == Qt.Orientation.Horizontal
            and 0 <= section < len(self.HEADERS)
        ):
            return self.HEADERS[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if (
            role != Qt.ItemDataRole.DisplayRole
            or not index.isValid()
            or not 0 <= index.row() < self.rowCount()
            or not 0 <= index.column() < len(self.HEADERS)
        ):
            return None

        # Um filtro muda as linhas visíveis, mas preserva o número original.
        packet_index = self.page_index * self.PAGE_SIZE + index.row()
        if self._visible_rows is not None:
            packet_index = self._visible_rows[packet_index]
        packet = self._packet_records[packet_index]
        column = index.column()

        if column == 0:
            return str(packet_index + 1)
        if column == 1:
            # A referência continua a ser o primeiro pacote da captura completa.
            first_timestamp = self._packet_records[0]["timestamp"]
            return f'{packet["timestamp"] - first_timestamp:.6f}'

        value = packet[self.FIELDS[column]]
        return "—" if value is None else str(value)

    # Partilha os registos existentes; não copia dicionários nem cria células Qt.
    def set_packets(self, packet_records):
        self.beginResetModel()
        self._packet_records = packet_records
        self._visible_rows = None
        self.page_index = 0
        self.endResetModel()

    # Limita a navegação às páginas existentes; uma captura vazia fica no índice zero.
    def set_page(self, page_index):
        page_index = max(0, min(page_index, self.page_count() - 1))
        if page_index == self.page_index:
            return
        self.beginResetModel()
        self.page_index = page_index
        self.endResetModel()

    # Guarda apenas os índices que correspondem aos três filtros em conjunto.
    def apply_filters(self, ip_filter, transport_filter, port_filter):
        visible_rows = None
        if ip_filter or transport_filter != "All" or port_filter != -1:
            expected_transport = (
                None if transport_filter == "Unclassified" else transport_filter
            )
            visible_rows = []
            for row, packet in enumerate(self._packet_records):
                if ip_filter and ip_filter not in (
                    packet["source_ip"], packet["destination_ip"],
                ):
                    continue
                if (
                    transport_filter != "All"
                    and packet["transport_protocol"] != expected_transport
                ):
                    continue
                if port_filter != -1 and port_filter not in (
                    packet["source_port"], packet["destination_port"],
                ):
                    continue
                visible_rows.append(row)

        # Avisa a vista para voltar a consultar os dados após mudar o filtro.
        self.beginResetModel()
        self._visible_rows = visible_rows
        # Um novo filtro começa na primeira página dos resultados completos.
        self.page_index = 0
        self.endResetModel()
        return self.filtered_count()
