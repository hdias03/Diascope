from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QTableView

from ui.traffic_model import TrafficModel


# A vista desenha as células visíveis; o modelo fornece os seus valores.
class TrafficView(QTableView):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.packet_model = TrafficModel(self)
        self.setModel(self.packet_model)

        # Mantém a tabela apenas de leitura e a seleção de linhas completas.
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setAlternatingRowColors(True)

        # Uma altura uniforme evita calcular o tamanho de cada uma das linhas.
        self.verticalHeader().setVisible(False)
        self.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)

        # Limita a medição das larguras a uma amostra, mesmo em capturas enormes.
        # O utilizador continua a poder ajustar as colunas manualmente.
        self.horizontalHeader().setResizeContentsPrecision(100)

    def display_packets(self, packet_records):
        self.packet_model.set_packets(packet_records)
        self.resizeColumnsToContents()

        # A amostra inicial tem números curtos; reserva espaço para o último pacote.
        number_width = self.fontMetrics().horizontalAdvance(
            str(len(packet_records)),
        ) + 20
        self.setColumnWidth(0, max(self.columnWidth(0), number_width))

    # Mantém a mesma ligação usada pela janela principal e pela contagem.
    def apply_filters(self, ip_filter, transport_filter, port_filter):
        return self.packet_model.apply_filters(
            ip_filter, transport_filter, port_filter,
        )
