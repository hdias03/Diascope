from PySide6.QtWidgets import (
    QAbstractItemView,
    QTableWidget,
    QTableWidgetItem,
)


# Apresenta os alertas e a evidência que levou à sua criação.
class AlertsView(QTableWidget):
    def __init__(self, parent=None):
        super().__init__(parent)

        headers = [
            "Severity",
            "Alert",
            "Source IP",
            "Destination IP",
            "Unique ports",
            "Packets",
            "Interval (s)",
            "Threshold",
        ]

        self.setColumnCount(len(headers))
        self.setHorizontalHeaderLabels(headers)

        self.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.verticalHeader().setVisible(False)
        self.setAlternatingRowColors(True)

    # Substitui os alertas anteriores pelos resultados da nova captura.
    def display_alerts(self, alerts):
        self.clearContents()
        self.setRowCount(len(alerts))

        for row_index, alert in enumerate(alerts):
            # O intervalo observado pode ser menor do que a janela da regra.
            duration = (
                alert["end_timestamp"]
                - alert["start_timestamp"]
            )

            threshold_text = (
                f">{alert['port_threshold']} ports "
                f"/ {alert['window_seconds']:g} s"
            )

            values = [
                alert["severity"],
                alert["title"],
                alert["source_ip"],
                alert["destination_ip"],
                alert["unique_port_count"],
                alert["packet_count"],
                f"{duration:.6f}",
                threshold_text,
            ]

            # Mantém acessíveis as portas e os números dos pacotes originais.
            ports_text = ", ".join(
                str(port) for port in alert["destination_ports"]
            )
            packets_text = ", ".join(
                str(number) for number in alert["packet_numbers"]
            )

            evidence = (
                f"Rule: {alert['title']}\n"
                f"Threshold: {threshold_text}\n"
                f"Start timestamp: {alert['start_timestamp']:.6f}\n"
                f"End timestamp: {alert['end_timestamp']:.6f}\n"
                f"Destination ports: {ports_text}\n"
                f"Packet numbers: {packets_text}"
            )

            for column_index, value in enumerate(values):
                item = QTableWidgetItem(str(value))

                # Mostra os detalhes quando o rato permanece sobre a célula.
                item.setToolTip(evidence)

                self.setItem(row_index, column_index, item)

        self.resizeColumnsToContents()