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
            "Evidence",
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

    # Apresenta os campos comuns e a evidência específica de cada regra.
    def display_alerts(self, alerts):
        self.clearContents()
        self.setRowCount(len(alerts))

        for row_index, alert in enumerate(alerts):
            # Mede o intervalo dos pacotes que justificaram este alerta.
            duration = (
                alert["end_timestamp"]
                - alert["start_timestamp"]
            )

            # O port scan conta portas de destino diferentes.
            if alert["rule"] == "port_scan":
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
                observation,
                alert["packet_count"],
                f"{duration:.6f}",
                threshold_text,
            ]

            # Permite localizar a evidência pelos números originais dos pacotes.
            packets_text = ", ".join(
                str(number)
                for number in alert["packet_numbers"]
            )

            evidence = (
                f"Rule: {alert['title']}\n"
                f"Observation: {observation}\n"
                f"Threshold: {threshold_text}\n"
                f"Start timestamp: {alert['start_timestamp']:.6f}\n"
                f"End timestamp: {alert['end_timestamp']:.6f}\n"
                f"{rule_details}\n"
                f"Packet numbers: {packets_text}"
            )

            for column_index, value in enumerate(values):
                item = QTableWidgetItem(str(value))

                # Mostra os detalhes completos ao passar o rato sobre a célula.
                item.setToolTip(evidence)

                self.setItem(
                    row_index,
                    column_index,
                    item,
                )

        self.resizeColumnsToContents()