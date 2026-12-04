import logging
import sys
from pathlib import Path

from core.app_logging import configure_logging, diagnostic_hint


def main():
    configure_logging()
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication, QMessageBox
    from ui.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("Diascope")

    def report_exception(exception_type, exception, traceback):
        logging.getLogger(__name__).error(
            "Unhandled application error", exc_info=(exception_type, exception, traceback)
        )
        QMessageBox.critical(
            None, "Unexpected error",
            "An unexpected error occurred.\n\n" + diagnostic_hint(),
        )

    sys.excepthook = report_exception

    project_directory = Path(__file__).resolve().parent
    icon_path = (
        project_directory
        / "assets"
        / "Diascope_iconeaplicacaopc.png"
    )

    if icon_path.is_file():
        app.setWindowIcon(QIcon(str(icon_path)))

    window = MainWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    try:
        main()
    except Exception:
        logging.getLogger(__name__).exception("Application startup failed")
        raise
