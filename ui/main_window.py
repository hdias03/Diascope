from PySide6.QtWidgets import QMainWindow, QLabel
from PySide6.QtCore import Qt


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("Diascope")
        self.resize(1200, 700)

        label = QLabel("Diascope\nAnálise de Tráfego de Rede")
        label.setAlignment(Qt.AlignCenter)

        self.setCentralWidget(label)