import sys
from pathlib import Path

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from ui.main_window import MainWindow


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("Diascope")

    # Localiza os assets a partir deste ficheiro,
    # independentemente da pasta onde o comando foi executado.
    project_directory = Path(__file__).resolve().parent
    icon_path = (
        project_directory
        / "assets"
        / "Diascope_iconeaplicacaopc.png"
    )

    # Define o ícone usado pelas janelas da aplicação.
    # Se o asset não existir, a aplicação continua a abrir.
    if icon_path.is_file():
        app.setWindowIcon(QIcon(str(icon_path)))

    window = MainWindow()
    window.show()

    sys.exit(app.exec())


# Inicia a aplicação apenas quando este ficheiro é executado diretamente.
if __name__ == "__main__":
    main()
