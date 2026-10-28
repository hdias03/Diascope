# Usa Pandas para organizar e agregar os registos produzidos pelo parser.
import pandas as pd


# Calcula um resumo da captura sem depender da interface ou do ficheiro original.
def calculate_statistics(packet_records):
    # Devolve um resultado consistente quando não existem pacotes.
    if not packet_records:
        return {
            "total_packets": 0,
            "total_bytes": 0,
            "duration_seconds": 0.0,
            "transport_counts": {},
            "observed_ip_count": 0,
        }

    # Converte a lista de dicionários numa tabela: uma linha por pacote.
    dataframe = pd.DataFrame(packet_records)

    # Usa os extremos temporais, mesmo que os pacotes estejam fora de ordem.
    first_timestamp = dataframe["timestamp"].min()
    last_timestamp = dataframe["timestamp"].max()

    # Mantém os pacotes sem TCP/UDP na contagem, identificando essa limitação.
    transport_counts = (
        dataframe["transport_protocol"]
        .fillna("Unclassified")
        .value_counts()
        .to_dict()
    )

    # Reúne os endereços de origem e destino numa única sequência.
    ip_addresses = pd.concat(
        [dataframe["source_ip"], dataframe["destination_ip"]],
        ignore_index=True,
    )

    # Exclui valores ausentes e conta cada endereço apenas uma vez.
    observed_ip_count = ip_addresses.dropna().nunique()

    # Converte os resultados numéricos para tipos nativos do Python.
    return {
        "total_packets": len(dataframe),
        "total_bytes": int(dataframe["length_bytes"].sum()),
        "duration_seconds": float(last_timestamp - first_timestamp),
        "transport_counts": transport_counts,
        "observed_ip_count": int(observed_ip_count),
    }