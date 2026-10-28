from PySide6.QtWidgets import (
    QAbstractItemView,
    QTableWidget,
    QTableWidgetItem,
)


# Apresenta os registos do parser numa tabela apenas de leitura.
class TrafficView(QTableWidget):
    def __init__(self, parent=None):
        super().__init__(parent)

        headers = [
            "No.",
            "Time (s)",
            "Source IP",
            "Destination IP",
            "Transport",
            "Source port",
            "Destination port",
            "Bytes",
            "TCP flags",
        ]

        self.setColumnCount(len(headers))
        self.setHorizontalHeaderLabels(headers)

        # Impede a edição dos dados capturados e seleciona linhas completas.
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        # Esconde a numeração automática porque já temos a coluna No.
        self.verticalHeader().setVisible(False)
        self.setAlternatingRowColors(True)

    # Substitui o conteúdo da tabela pelos pacotes da captura escolhida.
    def display_packets(self, packet_records):
        self.clearContents()
        self.setRowCount(len(packet_records))

        # Uma captura sem pacotes deixa a tabela vazia.
        if not packet_records:
            return

        # Apresenta o tempo relativo ao primeiro pacote, como no nosso Wireshark.
        first_timestamp = packet_records[0]["timestamp"]

        for row_index, packet in enumerate(packet_records):
            relative_time = packet["timestamp"] - first_timestamp

            values = [
                row_index + 1,
                f"{relative_time:.6f}",
                packet["source_ip"],
                packet["destination_ip"],
                packet["transport_protocol"],
                packet["source_port"],
                packet["destination_port"],
                packet["length_bytes"],
                packet["tcp_flags"],
            ]

            # Cada célula recebe texto; os dados originais permanecem separados.
            for column_index, value in enumerate(values):
                text = "—" if value is None else str(value)
                self.setItem(
                    row_index,
                    column_index,
                    QTableWidgetItem(text),
                )

        self.resizeColumnsToContents()