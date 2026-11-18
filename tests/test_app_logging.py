import logging
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.app_logging import HANDLER_NAME, configure_logging, diagnostic_hint


class AppLoggingTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = logging.getLogger()
        self.original_handlers = self.root.handlers[:]
        self.root.handlers = []
        self.addCleanup(self.restore_handlers)

    def restore_handlers(self):
        for handler in self.root.handlers[:]:
            self.root.removeHandler(handler)
            handler.close()
        self.root.handlers = self.original_handlers

    # O diagnóstico funciona sem stdout/stderr e não duplica handlers ao reconfigurar.
    def test_exception_is_recorded_without_console(self):
        with patch.dict("os.environ", {"LOCALAPPDATA": self.folder.name}), \
                patch("sys.stdout", None), patch("sys.stderr", None):
            path = configure_logging()
            self.assertEqual(configure_logging(), path)
            try:
                raise ValueError("Diagnostic test")
            except ValueError:
                logging.getLogger("diascope-test").exception("Capture failed")
        self.assertIn("ValueError: Diagnostic test", path.read_text(encoding="utf-8"))
        self.assertIn(str(path), diagnostic_hint())
        self.assertEqual(sum(h.name == HANDLER_NAME for h in self.root.handlers), 1)

    # Uma pasta indisponível usa a alternativa; falhar ambas não bloqueia a aplicação.
    def test_unwritable_log_directory_has_safe_fallback(self):
        blocked = Path(self.folder.name) / "blocked"
        blocked.write_text("not a directory", encoding="utf-8")
        with patch.dict("os.environ", {"LOCALAPPDATA": str(blocked)}), \
                patch("core.app_logging.tempfile.gettempdir", return_value=self.folder.name):
            path = configure_logging()
        self.assertEqual(path, Path(self.folder.name) / "Diascope" / "logs" / "diascope.log")
        self.restore_handlers()
        self.root.handlers = []
        with patch("core.app_logging.Path.mkdir", side_effect=PermissionError):
            self.assertIsNone(configure_logging())
        self.assertIn("unavailable", diagnostic_hint())


if __name__ == "__main__":
    unittest.main()
