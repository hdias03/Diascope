from PySide6.QtWidgets import QSizePolicy
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
from matplotlib.figure import Figure
from matplotlib.ticker import MaxNLocator, StrMethodFormatter


# Cores iguais às da interface; cada figura é embebida no Qt, sem janelas pyplot.
BACKGROUND = "#0a141e"
FOREGROUND = "#a9bfcd"
GRID = "#29404f"
CYAN = "#66dbf5"
PROTOCOL_COLORS = {"TCP": CYAN, "UDP": "#edc477", "Unclassified": "#718798"}


class TrafficChart(FigureCanvasQTAgg):
    def __init__(self, parent=None):
        self.figure = Figure(figsize=(5, 2.6), facecolor=BACKGROUND, layout="constrained")
        super().__init__(self.figure)
        self.setParent(parent)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.setMinimumWidth(0)
        self.setFixedHeight(260)
        self.axes = self.figure.add_subplot()
        self.show_empty("Open a capture to display this chart.")

    # Reutiliza o mesmo eixo para não acumular figuras ao trocar de captura.
    def _reset_axes(self):
        self.axes.clear()
        self.axes.set_axis_on()
        self.axes.set_facecolor(BACKGROUND)
        self.axes.tick_params(colors=FOREGROUND, labelsize=9, length=0, pad=6)
        for side, spine in self.axes.spines.items():
            spine.set_color(GRID)
            spine.set_visible(side in ("bottom", "left"))
        self.axes.xaxis.label.set_color(FOREGROUND)
        self.axes.yaxis.label.set_color(FOREGROUND)
        self.axes.xaxis.label.set_size(9)
        self.axes.yaxis.label.set_size(9)
        self.axes.set_axisbelow(True)

    def show_empty(self, message):
        self._reset_axes()
        self.axes.set_axis_off()
        self.axes.text(0.5, 0.5, message, transform=self.axes.transAxes,
                       ha="center", va="center", color=FOREGROUND, fontsize=10, wrap=True)
        self.setAccessibleDescription(message)
        self.draw_idle()

    # Deixa o scroll do Overview funcionar também quando o rato está sobre o gráfico.
    def wheelEvent(self, event):
        event.ignore()


class ProtocolChart(TrafficChart):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAccessibleName("Packets by transport protocol")

    def display_counts(self, counts):
        if not counts:
            self.show_empty("No packets in this capture.")
            return
        self._reset_axes()
        items = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
        names = [name for name, _ in items]
        values = [count for _, count in items]
        bars = self.axes.barh(names, values, height=0.5,
                              color=[PROTOCOL_COLORS.get(name, "#718798") for name in names])
        self.axes.invert_yaxis()
        self.axes.set_xlim(0, max(values) * 1.3)
        self.axes.xaxis.set_major_locator(MaxNLocator(nbins=4, integer=True))
        self.axes.xaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))
        self.axes.grid(axis="x", color=GRID, linewidth=0.6)
        self.axes.set_xlabel("Packets")
        self.axes.bar_label(bars, labels=[f"{value:,}" for value in values],
                            padding=5, color=FOREGROUND, fontsize=9)
        self.setAccessibleDescription("; ".join(f"{name}: {value} packets" for name, value in items))
        self.draw_idle()


class TimelineChart(TrafficChart):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAccessibleName("Captured bytes over time")

    def display_timeline(self, timeline):
        values = timeline["bytes_per_bin"]
        if not values:
            self.show_empty("No packets in this capture.")
            return
        self._reset_axes()
        edges = timeline["bin_edges_seconds"]
        self.axes.stairs(values, edges, fill=True, color=CYAN, alpha=0.18)
        self.axes.stairs(values, edges, color=CYAN, linewidth=1.4)
        self.axes.set_xlim(edges[0], edges[-1])
        self.axes.set_ylim(0, max(1, max(values) * 1.15))
        self.axes.xaxis.set_major_locator(MaxNLocator(nbins=5))
        self.axes.yaxis.set_major_locator(MaxNLocator(nbins=4, integer=True))
        self.axes.yaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))
        self.axes.grid(axis="y", color=GRID, linewidth=0.6)
        self.axes.set_xlabel("Time since earliest packet (s)")
        self.axes.set_ylabel("Captured bytes / interval")
        # O texto acessível também conserva os valores exatos dos intervalos.
        self.setAccessibleDescription("; ".join(
            f"{edges[index]:g}–{edges[index + 1]:g} s: {value} bytes"
            for index, value in enumerate(values)
        ))
        self.draw_idle()
