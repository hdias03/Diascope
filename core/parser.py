# Usa ferramentas nativas do Python para argumentos da linha de comandos e saída de erros.
import argparse
import os
import sys
from time import monotonic

# Ao executar este ficheiro diretamente, o Python procura os módulos na pasta core.
if __name__ == "__main__" and __spec__ is None:
    from processing import check_cancellation
else:
    from core.processing import check_cancellation

# Importa as funções necessárias do Scapy para ler capturas e trabalhar com IPv4, TCP e UDP.
from scapy.all import IP, TCP, UDP, PcapReader

# Importa a exceção do Scapy usada para erros de leitura de capturas.
from scapy.error import Scapy_Exception


# Limites iniciais da versão académica, incluindo a captura de 961 180 pacotes testada.
# O tamanho do ficheiro não indica quantos registos ficarão em memória.
MAX_CAPTURE_BYTES = 100 * 1024 * 1024
MAX_CAPTURE_PACKETS = 1_000_000


# Distingue uma captura demasiado grande de um formato inválido ou erro de acesso.
class CaptureLimitError(ValueError):
    pass


# Extrai os endereços IP, protocolo, portas, flags TCP, instante e tamanho de um pacote.
def extract_packet_info(packet):
    # Guarda o instante da captura, o tamanho capturado e os campos de rede disponíveis.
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

    # Extrai os endereços quando existe uma camada IPv4.
    if IP in packet:
        packet_info["source_ip"] = packet[IP].src
        packet_info["destination_ip"] = packet[IP].dst

    # Extrai o protocolo de transporte, as portas e as flags dos pacotes TCP.
    if TCP in packet:
        packet_info["transport_protocol"] = "TCP"
        packet_info["source_port"] = packet[TCP].sport
        packet_info["destination_port"] = packet[TCP].dport

        # Guarda as flags TCP como um número inteiro para futuras regras de deteção.
        packet_info["tcp_flags"] = int(packet[TCP].flags)

    # Verifica se existe UDP quando não foi encontrada uma camada TCP.
    elif UDP in packet:
        packet_info["transport_protocol"] = "UDP"
        packet_info["source_port"] = packet[UDP].sport
        packet_info["destination_port"] = packet[UDP].dport

    # Devolve os campos extraídos num dicionário.
    return packet_info


# Lê uma captura e reúne a informação extraída de todos os pacotes.
def parse_pcap(file_path, *, progress_callback=None, cancel_requested=None):
    parsed_packets = []
    check_cancellation(cancel_requested)
    last_progress = monotonic()
    if progress_callback is not None:
        progress_callback(0)

    # O with exterior fecha o ficheiro mesmo se a criação do leitor falhar.
    # Isto evita deixar capturas inválidas bloqueadas no Windows.
    with open(file_path, "rb") as capture_file:
        # Verifica o ficheiro aberto antes de entregar os dados ao Scapy.
        if os.fstat(capture_file.fileno()).st_size > MAX_CAPTURE_BYTES:
            raise CaptureLimitError(
                f"Capture exceeds the {MAX_CAPTURE_BYTES / (1024 * 1024):g} MiB "
                "file size limit. Open a smaller capture. No partial results were loaded."
            )

        with PcapReader(capture_file) as reader:
            # Lê um pacote de cada vez, em vez de guardar todos os objetos Scapy.
            # Conserva apenas os campos usados pela análise, interface e exportação.
            for packet in reader:
                # Sai pelos contextos with, fechando o ficheiro sem devolver dados parciais.
                check_cancellation(cancel_requested)
                # Aceita exatamente o limite; o pacote seguinte rejeita a análise completa.
                # Não devolve uma amostra que possa produzir estatísticas ou alertas incompletos.
                if len(parsed_packets) >= MAX_CAPTURE_PACKETS:
                    raise CaptureLimitError(
                        f"Capture exceeds the {MAX_CAPTURE_PACKETS:,} packet limit. "
                        "Open a smaller capture. No partial results were loaded."
                    )
                packet_info = extract_packet_info(packet)
                parsed_packets.append(packet_info)

                # Limita os sinais para não sobrecarregar a interface em capturas grandes.
                if progress_callback is not None and monotonic() - last_progress >= 0.1:
                    progress_callback(len(parsed_packets))
                    last_progress = monotonic()

    # Os registos continuam completos e na ordem original da captura.
    check_cancellation(cancel_requested)
    if progress_callback is not None:
        progress_callback(len(parsed_packets))
    return parsed_packets


# Fornece um ponto de entrada de linha de comandos para verificar manualmente o parser.
def run_cli():
    # Aceita o caminho para uma captura e um número de pacote opcional.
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

    # Rejeita zero e números negativos antes de ler a captura.
    if args.packet is not None and args.packet < 1:
        argument_parser.error("--packet must be greater than or equal to 1.")

    # Mantém o tratamento de erros apresentado ao utilizador separado das funções de análise.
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

    # Verifica o limite superior antes de aceder ao elemento selecionado da lista.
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

        # Uma captura válida pode conter cabeçalho sem qualquer registo de pacote.
        if total_packets == 0:
            print("The capture contains no packets.")
            return 0

        # Limita a saída no terminal enquanto continua a analisar a captura completa.
        print("Preview: up to 5 packets")
        for packet_number, packet_info in enumerate(
            parsed_packets[:5], start=1
        ):
            print(f"Packet {packet_number}: {packet_info}")

    # Indica ao terminal que a execução terminou com sucesso.
    return 0


# Executa o ponto de entrada da linha de comandos apenas quando este módulo é executado diretamente.
if __name__ == "__main__":
    raise SystemExit(run_cli())
