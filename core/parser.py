import argparse
import os
import sys
from time import monotonic

if __name__ == "__main__" and __spec__ is None:
    from processing import check_cancellation
else:
    from core.processing import check_cancellation

from scapy.all import IP, TCP, UDP, PcapReader

from scapy.error import Scapy_Exception


MAX_CAPTURE_BYTES = 100 * 1024 * 1024
MAX_CAPTURE_PACKETS = 1_000_000


class CaptureLimitError(ValueError):
    pass


def extract_packet_info(packet):
    packet_info = {
        "timestamp": float(packet.time),
        "length_bytes": len(packet),
        "source_ip": None,
        "destination_ip": None,
        "transport_protocol": None,
        "source_port": None,
        "destination_port": None,
        "tcp_flags": None,
    }

    if IP in packet:
        packet_info["source_ip"] = packet[IP].src
        packet_info["destination_ip"] = packet[IP].dst

    if TCP in packet:
        packet_info["transport_protocol"] = "TCP"
        packet_info["source_port"] = packet[TCP].sport
        packet_info["destination_port"] = packet[TCP].dport

        packet_info["tcp_flags"] = int(packet[TCP].flags)

    elif UDP in packet:
        packet_info["transport_protocol"] = "UDP"
        packet_info["source_port"] = packet[UDP].sport
        packet_info["destination_port"] = packet[UDP].dport

    return packet_info


def parse_pcap(file_path, *, progress_callback=None, cancel_requested=None):
    parsed_packets = []
    check_cancellation(cancel_requested)
    last_progress = monotonic()
    if progress_callback is not None:
        progress_callback(0)

    with open(file_path, "rb") as capture_file:
        if os.fstat(capture_file.fileno()).st_size > MAX_CAPTURE_BYTES:
            raise CaptureLimitError(
                f"Capture exceeds the {MAX_CAPTURE_BYTES / (1024 * 1024):g} MiB "
                "file size limit. Open a smaller capture. No partial results were loaded."
            )

        with PcapReader(capture_file) as reader:
            for packet in reader:
                check_cancellation(cancel_requested)
                if len(parsed_packets) >= MAX_CAPTURE_PACKETS:
                    raise CaptureLimitError(
                        f"Capture exceeds the {MAX_CAPTURE_PACKETS:,} packet limit. "
                        "Open a smaller capture. No partial results were loaded."
                    )
                packet_info = extract_packet_info(packet)
                parsed_packets.append(packet_info)

                if progress_callback is not None and monotonic() - last_progress >= 0.1:
                    progress_callback(len(parsed_packets))
                    last_progress = monotonic()

    check_cancellation(cancel_requested)
    if progress_callback is not None:
        progress_callback(len(parsed_packets))
    return parsed_packets


def run_cli():
    argument_parser = argparse.ArgumentParser(
        description="Read a capture and display extracted packet information."
    )
    argument_parser.add_argument(
        "file_path",
        help="Path to the capture file."
    )
    argument_parser.add_argument(
        "--packet",
        type=int,
        help="Display one packet using Wireshark's numbering, starting at 1."
    )
    args = argument_parser.parse_args()

    if args.packet is not None and args.packet < 1:
        argument_parser.error("--packet must be greater than or equal to 1.")

    try:
        parsed_packets = parse_pcap(args.file_path)

    except FileNotFoundError:
        print("Error: capture file not found.", file=sys.stderr)
        return 1

    except PermissionError:
        print("Error: permission denied when opening the capture.", file=sys.stderr)
        return 1

    except CaptureLimitError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    except Scapy_Exception:
        print(
            "Error: unable to read the capture. "
            "The file may be invalid or unsupported.",
            file=sys.stderr
        )
        return 1

    except OSError as error:
        print(f"Error: unable to access the capture: {error}", file=sys.stderr)
        return 1

    total_packets = len(parsed_packets)

    if args.packet is not None:
        if args.packet > total_packets:
            print(
                f"Error: packet {args.packet} does not exist. "
                f"The capture contains {total_packets} packets.",
                file=sys.stderr
            )
            return 1

        print("Total packets:", total_packets)
        print("Packet:", args.packet)
        print(parsed_packets[args.packet - 1])

    else:
        print("Total packets:", total_packets)

        if total_packets == 0:
            print("The capture contains no packets.")
            return 0

        print("Preview: up to 5 packets")
        for packet_number, packet_info in enumerate(
            parsed_packets[:5], start=1
        ):
            print(f"Packet {packet_number}: {packet_info}")

    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
