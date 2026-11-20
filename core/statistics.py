# Usa Pandas para organizar e agregar os registos produzidos pelo parser.
import math

import pandas as pd

from core.processing import check_cancellation


# Agrupa bytes em intervalos regulares, sem criar um ponto gráfico por pacote.
def calculate_traffic_timeline(packet_records, *, cancel_requested=None):
    check_cancellation(cancel_requested)
    if not packet_records:
        return {"bin_edges_seconds": [], "bytes_per_bin": [], "bin_width_seconds": 0.0}

    # O primeiro instante cronológico é a referência, mesmo em capturas fora de ordem.
    start = min(packet["timestamp"] for packet in packet_records)
    end = max(packet["timestamp"] for packet in packet_records)
    duration = end - start
    width = max(1.0, duration / 120)
    count = max(1, min(120, math.ceil(duration / width)))
    totals = [0] * count
    for packet_index, packet in enumerate(packet_records):
        if packet_index % 1024 == 0:
            check_cancellation(cancel_requested)
        # Os intervalos são [início, fim); o último inclui também o extremo final.
        index = min(count - 1, int((packet["timestamp"] - start) / width))
        totals[index] += packet["length_bytes"]

    check_cancellation(cancel_requested)
    return {
        "bin_edges_seconds": [index * width for index in range(count + 1)],
        "bytes_per_bin": totals,
        "bin_width_seconds": width,
    }


# Calcula um resumo da captura sem depender da interface ou do ficheiro original.
def calculate_statistics(packet_records, *, cancel_requested=None):
    check_cancellation(cancel_requested)
    # Devolve um resultado consistente quando não existem pacotes.
    if not packet_records:
        return {
            "total_packets": 0,
            "total_bytes": 0,
            "duration_seconds": 0.0,
            "transport_counts": {},
            "observed_ip_count": 0,
            "traffic_timeline": calculate_traffic_timeline(packet_records),
        }

    # Converte a lista de dicionários numa tabela: uma linha por pacote.
    dataframe = pd.DataFrame(packet_records)
    # Operações Pandas terminam normalmente; o cancelamento é verificado entre elas.
    check_cancellation(cancel_requested)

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
    check_cancellation(cancel_requested)

    # Reúne os endereços de origem e destino numa única sequência.
    ip_addresses = pd.concat(
        [dataframe["source_ip"], dataframe["destination_ip"]],
        ignore_index=True,
    )

    # Exclui valores ausentes e conta cada endereço apenas uma vez.
    observed_ip_count = ip_addresses.dropna().nunique()
    check_cancellation(cancel_requested)

    # Converte os resultados numéricos para tipos nativos do Python.
    return {
        "total_packets": len(dataframe),
        "total_bytes": int(dataframe["length_bytes"].sum()),
        "duration_seconds": float(last_timestamp - first_timestamp),
        "transport_counts": transport_counts,
        "observed_ip_count": int(observed_ip_count),
        "traffic_timeline": calculate_traffic_timeline(
            packet_records, cancel_requested=cancel_requested,
        ),
    }


# Calcula os principais IPs de origem e portas de destino da captura.
def calculate_traffic_rankings(packet_records, limit=5, *, cancel_requested=None):
    check_cancellation(cancel_requested)
    if limit < 1:
        raise ValueError("limit must be at least 1.")

    # Mantém o mesmo formato de resultado para capturas vazias.
    if not packet_records:
        return {
            "top_sources": [],
            "top_destination_ports": [],
        }

    dataframe = pd.DataFrame(packet_records)
    check_cancellation(cancel_requested)

    # Agrupa os pacotes pelo IP de origem.
    # size conta os pacotes; sum soma os bytes capturados.
    source_summary = (
        dataframe
        .dropna(subset=["source_ip"])
        .groupby("source_ip", as_index=False)
        .agg(
            packet_count=("length_bytes", "size"),
            total_bytes=("length_bytes", "sum"),
        )
    )

    # Mostra primeiro quem enviou mais bytes.
    # Em caso de empate, ordena pelo texto do IP para manter consistência.
    source_summary = (
        source_summary
        .sort_values(
            ["total_bytes", "source_ip"],
            ascending=[False, True],
        )
        .head(limit)
    )
    check_cancellation(cancel_requested)

    # Considera apenas portas disponíveis em pacotes TCP ou UDP.
    port_packets = dataframe.loc[
        dataframe["transport_protocol"].isin(["TCP", "UDP"])
    ].dropna(subset=["destination_port"])

    # A mesma porta em TCP e UDP representa duas entradas distintas.
    port_summary = (
        port_packets
        .groupby(
            ["transport_protocol", "destination_port"],
            as_index=False,
        )
        .agg(
            packet_count=("length_bytes", "size"),
        )
    )

    # Ordena por frequência e usa protocolo e porta para desempatar.
    port_summary = (
        port_summary
        .sort_values(
            ["packet_count", "transport_protocol", "destination_port"],
            ascending=[False, True, True],
        )
        .head(limit)
    )
    check_cancellation(cancel_requested)

    # Converte as linhas do Pandas em dicionários com tipos Python.
    top_sources = [
        {
            "source_ip": row.source_ip,
            "packet_count": int(row.packet_count),
            "total_bytes": int(row.total_bytes),
        }
        for row in source_summary.itertuples(index=False)
    ]

    # Converte a porta para int porque valores ausentes podem provocar
    # uma representação numérica com casas decimais no DataFrame.
    top_destination_ports = [
        {
            "transport_protocol": row.transport_protocol,
            "destination_port": int(row.destination_port),
            "packet_count": int(row.packet_count),
        }
        for row in port_summary.itertuples(index=False)
    ]

    return {
        "top_sources": top_sources,
        "top_destination_ports": top_destination_ports,
    }
