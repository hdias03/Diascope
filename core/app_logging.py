import logging
import os
import tempfile
from logging.handlers import RotatingFileHandler
from pathlib import Path


HANDLER_NAME = "diascope-file"


# Guarda o diagnóstico fora da pasta de instalação, que pode não ser gravável.
def configure_logging():
    root = logging.getLogger()
    for handler in root.handlers:
        if handler.name == HANDLER_NAME:
            return Path(handler.baseFilename)

    local_data = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    directories = [local_data / "Diascope" / "logs", Path(tempfile.gettempdir()) / "Diascope" / "logs"]
    for directory in directories:
        try:
            directory.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(
                directory / "diascope.log", maxBytes=1_000_000,
                backupCount=2, encoding="utf-8",
            )
        except OSError:
            continue
        handler.set_name(HANDLER_NAME)
        handler.setLevel(logging.WARNING)
        handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s: %(message)s"
        ))
        root.addHandler(handler)
        return Path(handler.baseFilename)

    # Uma falha de escrita do diagnóstico não deve impedir a abertura da interface.
    return None


def diagnostic_hint():
    for handler in logging.getLogger().handlers:
        if handler.name == HANDLER_NAME:
            return f"Details were recorded in:\n{handler.baseFilename}"
    return "The diagnostic log is unavailable. Please report the steps that caused this error."
