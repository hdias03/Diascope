# Paleta e regras visuais centralizadas para a bancada de análise.
APPLICATION_STYLE = """
QMainWindow, QWidget#AppContent, QWidget#OverviewContent, QScrollArea#OverviewScroll {
    background: #0a141e; color: #e1edf4;
}
QWidget { color: #e1edf4; font-family: 'Segoe UI'; font-size: 13px; }
QLabel { background: transparent; }
QFrame#AppHeader { background: #0e202e; border-bottom: 1px solid #29404f; }
QLabel#BrandTitle { font-size: 20px; font-weight: 600; }
QLabel#BrandSubtitle, QLabel#Eyebrow { color: #91a9b9; font-size: 11px; }
QLabel#Muted { color: #91a9b9; font-size: 12px; }
QLabel#CaptureTitle { font-family: Consolas; font-size: 22px; }
QLabel#MetricValue { font-family: Consolas; font-size: 26px; }
QFrame#MetricStrip { border-top: 1px solid #29404f; border-bottom: 1px solid #29404f; }
QLabel#SectionTitle { font-size: 14px; font-weight: 600; }
QLabel#EmptyTable { color: #91a9b9; padding: 14px 0; }
QFrame#AlertSummary { background: #101e2a; border-left: 2px solid #29404f; }
QFrame#AlertSummary[hasAlert="true"] { border-left-color: #edc477; }
QLabel#AlertSeverity { color: #edc477; font-size: 11px; }
QLabel#AlertPair { font-family: Consolas; }
QPushButton {
    background: #101e2a; border: 1px solid #385568; border-radius: 3px;
    padding: 7px 12px; color: #e1edf4;
}
QPushButton:hover { background: #153544; border-color: #66dbf5; }
QPushButton:focus { border: 1px solid #66dbf5; }
QPushButton:pressed { background: #1c4759; }
QPushButton:disabled { color: #718798; border-color: #29404f; background: #0e202e; }
QPushButton#OpenCapture { background: #153544; border-color: #66dbf5; color: #66dbf5; }
QPushButton#OpenCapture:disabled { color: #718798; border-color: #29404f; }
QTabWidget::pane { border: 0; background: #0a141e; }
QTabBar::tab { background: #0e202e; color: #91a9b9; padding: 12px 22px; border-bottom: 2px solid #29404f; }
QTabBar::tab:selected { background: #0a141e; color: #66dbf5; border-bottom-color: #66dbf5; }
QTabBar::tab:hover { color: #e1edf4; }
QTableView {
    background: #0a141e; alternate-background-color: #101e2a; color: #e1edf4;
    gridline-color: #29404f; border: 0; selection-background-color: #153f52;
    selection-color: #ffffff;
}
QTableView#EvidenceTable { font-family: Consolas; }
QTableView::item { padding: 3px 5px; border-bottom: 1px solid #172c3a; }
QTableView::item:selected { background: #153f52; color: #ffffff; }
QPlainTextEdit#AlertEvidence {
    background: #101e2a; color: #c7dbe7; font-family: Consolas;
    border: 0; border-left: 2px solid #edc477; padding: 12px;
    selection-background-color: #25566b;
}
QSplitter::handle { background: #29404f; height: 2px; }
QHeaderView { background: #0e202e; }
QHeaderView::section { background: #0e202e; color: #a9bfcd; font-weight: normal; padding: 7px 5px; border: 0; border-bottom: 1px solid #29404f; }
QWidget#OverviewContent QTableView { font-family: Consolas; }
QWidget#OverviewContent QHeaderView::section { background: #0a141e; font-family: 'Segoe UI'; font-size: 11px; }
QLineEdit, QComboBox, QSpinBox {
    background: #101e2a; color: #e1edf4; border: 1px solid #385568; padding: 5px;
    selection-background-color: #153f52;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border-color: #66dbf5; }
QStatusBar { background: #0e202e; color: #91a9b9; border-top: 1px solid #29404f; }
QToolTip { background: #182d3c; color: #e1edf4; border: 1px solid #385568; padding: 5px; }
QMessageBox { background: #101e2a; }
QComboBox QAbstractItemView { background: #101e2a; color: #e1edf4; selection-background-color: #153f52; }
QScrollBar:vertical { background: #0a141e; width: 12px; margin: 0; }
QScrollBar::handle:vertical { background: #385568; min-height: 24px; border-radius: 4px; margin: 2px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: #0a141e; }
QScrollBar:horizontal { background: #0a141e; height: 12px; margin: 0; }
QScrollBar::handle:horizontal { background: #385568; min-width: 24px; border-radius: 4px; margin: 2px; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal { background: #0a141e; }
"""
