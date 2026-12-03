from datetime import datetime
from html import escape

from PySide6.QtCore import QIODevice, QSaveFile
from PySide6.QtGui import QPageSize, QPdfWriter, QTextDocument


def _number_list(numbers):
    # Short paragraphs let long evidence lists flow across page boundaries.
    return "".join(
        "<div>" + ", ".join(map(str, numbers[start:start + 48])) + "</div>"
        for start in range(0, len(numbers), 48)
    )


def _report_html(source, stats, settings, alerts):
    generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %z")
    transports = " · ".join(
        f"{escape(protocol)} {count:,}"
        for protocol, count in sorted(stats["transport_counts"].items())
    )
    sections = [f"""
        <style>
        body {{ font-family: 'Segoe UI', sans-serif; font-size: 10pt; color: #172f39 }}
        h1 {{ font-size: 22pt; margin-top: 3pt; margin-bottom: 5pt }}
        h2 {{ color: #12675e; font-size: 14pt; margin-top: 14pt }}
        h3 {{ font-size: 11pt; margin-bottom: 3pt }}
        p {{ margin-top: 3pt; margin-bottom: 4pt }}
        </style>
        <p style="color:#12675e"><b>DIASCOPE</b></p>
        <h1>Capture analysis report</h1>
        <p><b>Source</b> &nbsp; {escape(source)}</p>
        <p><b>Generated</b> &nbsp; {generated}</p>
        <h2>Capture summary</h2>
        <p>{stats['total_packets']:,} packets · {stats['total_bytes']:,} bytes ·
        {stats['duration_seconds']:.6f} s · {stats['observed_ip_count']:,} distinct IPv4 addresses</p>
        <p><b>Transport</b> &nbsp; {transports or 'No packets captured'}</p>
        <h2>Detection settings</h2>
        <p>Each rule counts activity from one source IP to one destination IP.</p>
        <p><b>Possible Port Scan</b> · More than {settings.port_threshold} distinct destination ports
        in {settings.port_window_seconds:g} s.</p>
        <p><b>High SYN Activity</b> · More than {settings.syn_threshold} SYN packets without ACK
        in {settings.syn_window_seconds:g} s.</p>
        <p><b>Repeated TCP resets</b> · More than {settings.rst_threshold} packets with RST set
        in {settings.rst_window_seconds:g} s.</p>
        <h2>Alerts ({len(alerts)})</h2>
    """]
    if not alerts:
        sections.append("<p>No alerts were generated with these settings.</p>")
    for index, alert in enumerate(alerts, 1):
        sections.append(f"""
            <h3>{index}. {escape(alert['title'])} · {escape(alert['severity'])}</h3>
            <p>{escape(alert['source_ip'])} → {escape(alert['destination_ip'])}</p>
            <p>{alert['packet_count']} packets ·
            {alert['end_timestamp'] - alert['start_timestamp']:.6f} s observed</p>
            <p>Start / end (Unix seconds): {alert['start_timestamp']:.6f} / {alert['end_timestamp']:.6f}</p>
        """)
        if alert["rule"] == "port_scan":
            sections.append(f"<p><b>Distinct destination ports ({alert['unique_port_count']})</b></p>")
            sections.append(_number_list(alert["destination_ports"]))
        sections.append("<p><b>Evidence packet numbers</b></p>")
        sections.append(_number_list(alert["packet_numbers"]))
    return "".join(sections)


def export_report_pdf(path, source, statistics, settings, alerts):
    document = QTextDocument()
    document.setHtml(_report_html(source, statistics, settings, alerts))

    # Commit only after Qt has finished writing the PDF trailer.
    output = QSaveFile(str(path))
    if not output.open(QIODevice.OpenModeFlag.WriteOnly):
        raise OSError(output.errorString())
    writer = QPdfWriter(output)
    try:
        writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
        writer.setResolution(96)
        writer.setTitle("Diascope — Capture analysis report")
        writer.setCreator("Diascope")
        document.print_(writer)
    finally:
        del writer
    if not output.commit():
        raise OSError(output.errorString())
