from PySide6.QtWidgets import (
    QDialog, QDialogButtonBox, QDoubleSpinBox, QFormLayout, QGroupBox,
    QLabel, QSpinBox, QVBoxLayout,
)

from core.detectors import DEFAULT_SETTINGS, DetectionSettings


class DetectionSettingsDialog(QDialog):
    def __init__(self, settings, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Detection settings")
        layout = QVBoxLayout(self)
        hint = QLabel(
            "An alert is raised when the count exceeds its limit within the time "
            "window for the same source and destination IP pair."
        )
        hint.setWordWrap(True)
        layout.addWidget(hint)

        self.port_threshold = QSpinBox()
        self.port_threshold.setRange(1, 65536)
        self.syn_threshold = QSpinBox()
        self.syn_threshold.setRange(1, 2147483647)
        self.port_window = self._add_rule(
            layout, "Port scan", "Distinct destination ports", self.port_threshold,
        )
        self.syn_window = self._add_rule(
            layout, "SYN activity", "SYN packets without ACK", self.syn_threshold,
        )
        self.rst_threshold = QSpinBox()
        self.rst_threshold.setRange(1, 2147483647)
        self.rst_window = self._add_rule(
            layout, "Repeated TCP resets", "Packets with RST set", self.rst_threshold,
        )
        self._display(settings)

        scope = QLabel("Changes apply to the current capture and future captures in this session.")
        scope.setWordWrap(True)
        layout.addWidget(scope)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Apply | QDialogButtonBox.StandardButton.Cancel
            | QDialogButtonBox.StandardButton.RestoreDefaults
        )
        buttons.button(QDialogButtonBox.StandardButton.Apply).clicked.connect(self.accept)
        buttons.rejected.connect(self.reject)
        buttons.button(QDialogButtonBox.StandardButton.RestoreDefaults).clicked.connect(
            lambda: self._display(DEFAULT_SETTINGS)
        )
        layout.addWidget(buttons)

    def _add_rule(self, layout, title, label, threshold):
        group = QGroupBox(title)
        form = QFormLayout(group)
        form.addRow(label, threshold)
        window = QDoubleSpinBox()
        window.setDecimals(3)
        window.setRange(0.001, 2147483647)
        window.setSuffix(" s")
        form.addRow("Time window", window)
        layout.addWidget(group)
        return window

    def _display(self, settings):
        self.port_threshold.setValue(settings.port_threshold)
        self.port_window.setValue(settings.port_window_seconds)
        self.syn_threshold.setValue(settings.syn_threshold)
        self.syn_window.setValue(settings.syn_window_seconds)
        self.rst_threshold.setValue(settings.rst_threshold)
        self.rst_window.setValue(settings.rst_window_seconds)

    # Os campos são um rascunho até o utilizador escolher Apply.
    def settings(self):
        return DetectionSettings(
            port_threshold=self.port_threshold.value(),
            port_window_seconds=self.port_window.value(),
            syn_threshold=self.syn_threshold.value(),
            syn_window_seconds=self.syn_window.value(),
            rst_threshold=self.rst_threshold.value(),
            rst_window_seconds=self.rst_window.value(),
        )
