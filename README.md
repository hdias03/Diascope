# Diascope

Diascope is a Windows desktop application for analysing network traffic. Open a PCAP or PCAPNG file or start a short live capture, inspect the traffic, and follow a detection alert back to the numbered packets that triggered it.

I developed Diascope as a cybersecurity course project. I used Wireshark to check packet fields and compared the detector results with captures from an isolated VMware lab.

## Run on Windows

The project was tested with 64-bit Python 3.15.1. From the repository directory, run these commands in PowerShell:

```powershell
py -3.15 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

For live capture, install the Windows packet capture driver and select an interface your account can capture from. [Npcap](https://npcap.com/)

## Try an analysis

1. Select **Open PCAP** and choose a capture file. **Overview** shows packet and byte totals, protocol distribution, traffic volume over time, and the most active IPv4 addresses and destination ports.
2. Open **Traffic** to filter by IP address, transport protocol, or port. In **Alerts**, select a detection and click **View packets** to inspect its evidence with the original capture numbering.
3. Use **Detection settings** in the Alerts tab to adjust a threshold or time window. Diascope recalculates alerts for the loaded capture and applies the settings to subsequent captures in the same session.
4. Choose **Export report PDF** in Overview for a report with the capture summary, active rule settings, and alert evidence. CSV exports are available for the full packet list, all alerts, or the evidence for a selected alert.

To try a live session, select **Live capture**, choose a network interface, and watch the packet preview. **Stop and analyse** opens the results in the same views used for PCAP files. A live session ends automatically after 60 seconds or 10,000 packets, whichever comes first. File analysis supports up to 100 MiB and 1,000,000 packets per capture.

## Detection rules

Each rule uses a sliding time window for a directional pair of IPv4 addresses. An alert is raised when the count **exceeds** its threshold. Each rule produces at most one alert per pair per capture.

| Alert | What is counted | Default threshold |
| --- | --- | --- |
| Possible Port Scan | Distinct TCP or UDP destination ports contacted by the sender | More than 20 in 10 s |
| High SYN Activity | TCP packets with SYN set and ACK clear | More than 100 in 10 s |
| Repeated TCP resets | TCP packets with RST set, including RST+ACK | More than 10 in 1 s |

For example, the scan capture from the lab contained 60 packets. The eleventh TCP reset triggered an alert at packet 22. In the opposite direction, the twenty-first distinct destination port triggered a port-scan alert at packet 41. The [reset detector test](tests/test_rst_detector.py) reproduces the interleaved request and reset pattern with synthetic records.

## Development

The application uses Scapy for packet handling, pandas for statistics, PySide6 for the desktop interface and PDF output, and Matplotlib for charts. Packet parsing and detection live in [core](core/), desktop views in [ui](ui/), and report writers in [exports](exports/).

Run the automated tests from the repository directory. They use generated packets and temporary files and can run without the private lab captures.

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
```

## Windows packaging

The application runs from source with the files in this repository. The branded Windows build additionally needs PyInstaller and the private artwork in `assets/`, including `Diascope_iconeaplicacaopc.png` and `Diascope_logoprincipal.png`.

```powershell
.\.venv\Scripts\python.exe -m PyInstaller --noconfirm Diascope.spec
```

Launch `dist\Diascope\Diascope.exe` with its `_internal` directory alongside it. To produce the installer, compile [Diascope.iss](installer/Diascope.iss) with Inno Setup after building the application. The installer creates a Start menu entry and offers a desktop shortcut.
