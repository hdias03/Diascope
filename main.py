import logging
import sys
from pathlib import Path

from core.app_logging import configure_logging, diagnostic_hint


def main():
    # Configura o registo antes de importar as dependências da interface.
    configure_logging()
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication, QMessageBox
    from ui.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("Diascope")

    # Os erros de callbacks Qt também ficam registados quando não existe terminal.
    def report_exception(exception_type, exception, traceback):
        logging.getLogger(__name__).error(
            "Unhandled application error", exc_info=(exception_type, exception, traceback)
        )
        QMessageBox.critical(
            None, "Unexpected error",
            "An unexpected error occurred.\n\n" + diagnostic_hint(),
        )

    sys.excepthook = report_exception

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
    try:
        main()
    except Exception:
        # O PyInstaller pode mostrar a falha de arranque; conservamos também o diagnóstico.
        logging.getLogger(__name__).exception("Application startup failed")
        raise
