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

    # Esconde as linhas que não correspondem aos filtros e conta as visíveis.
    def apply_filters(self, ip_filter, transport_filter, port_filter):
        visible_count = 0

        for row_index in range(self.rowCount()):
            source_ip = self.item(row_index, 2).text()
            destination_ip = self.item(row_index, 3).text()
            transport = self.item(row_index, 4).text()
            source_port = self.item(row_index, 5).text()
            destination_port = self.item(row_index, 6).text()

            # Um IP vazio aceita todos; caso contrário, exige correspondência exata.
            ip_matches = (
                not ip_filter
                or ip_filter in (source_ip, destination_ip)
            )

            # Os campos de transporte ausentes aparecem como um travessão.
            expected_transport = (
                "—" if transport_filter == "Unclassified"
                else transport_filter
            )

            transport_matches = (
                transport_filter == "All"
                or transport == expected_transport
            )

            # -1 representa qualquer porta; os outros valores são portas concretas.
            port_matches = (
                port_filter == -1
                or str(port_filter) in (source_port, destination_port)
            )

            # Todos os filtros ativos têm de corresponder ao mesmo pacote.
            matches = (
                ip_matches
                and transport_matches
                and port_matches
            )

            self.setRowHidden(row_index, not matches)

            if matches:
                visible_count += 1

        return visible_count