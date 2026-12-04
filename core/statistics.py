import math

import pandas as pd

from core.processing import check_cancellation


def calculate_traffic_timeline(packet_records, *, cancel_requested=None):
    check_cancellation(cancel_requested)
    if not packet_records:
        return {"bin_edges_seconds": [], "bytes_per_bin": [], "bin_width_seconds": 0.0}

    start = min(packet["timestamp"] for packet in packet_records)
    end = max(packet["timestamp"] for packet in packet_records)
    duration = end - start
    width = max(1.0, duration / 120)
    count = max(1, min(120, math.ceil(duration / width)))
    totals = [0] * count
    for packet_index, packet in enumerate(packet_records):
        if packet_index % 1024 == 0:
            check_cancellation(cancel_requested)
        index = min(count - 1, int((packet["timestamp"] - start) / width))
        totals[index] += packet["length_bytes"]

    check_cancellation(cancel_requested)
    return {
        "bin_edges_seconds": [index * width for index in range(count + 1)],
        "bytes_per_bin": totals,
        "bin_width_seconds": width,
    }


def calculate_statistics(packet_records, *, cancel_requested=None):
    check_cancellation(cancel_requested)
    if not packet_records:
        return {
            "total_packets": 0,
            "total_bytes": 0,
            "duration_seconds": 0.0,
            "transport_counts": {},
            "observed_ip_count": 0,
            "traffic_timeline": calculate_traffic_timeline(packet_records),
        }

    dataframe = pd.DataFrame(packet_records)
    check_cancellation(cancel_requested)

    first_timestamp = dataframe["timestamp"].min()
    last_timestamp = dataframe["timestamp"].max()

    transport_counts = (
        dataframe["transport_protocol"]
        .fillna("Unclassified")
        .value_counts()
        .to_dict()
    )
    check_cancellation(cancel_requested)

    ip_addresses = pd.concat(
        [dataframe["source_ip"], dataframe["destination_ip"]],
        ignore_index=True,
    )

    observed_ip_count = ip_addresses.dropna().nunique()
    check_cancellation(cancel_requested)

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


def _rank_addresses(dataframe, field, limit):
    summary = (
        dataframe.groupby(field, as_index=False)
        .agg(packet_count=("length_bytes", "size"), total_bytes=("length_bytes", "sum"))
        .sort_values(["total_bytes", field], ascending=[False, True])
        .head(limit)
    )
    return summary.to_dict("records")


def calculate_traffic_rankings(packet_records, limit=5, *, cancel_requested=None):
    check_cancellation(cancel_requested)
    if limit < 1:
        raise ValueError("limit must be at least 1.")

    if not packet_records:
        return {
            "top_sources": [],
            "top_destinations": [],
            "top_destination_ports": [],
        }

    dataframe = pd.DataFrame(packet_records)
    check_cancellation(cancel_requested)

    top_sources = _rank_addresses(dataframe, "source_ip", limit)
    check_cancellation(cancel_requested)
    top_destinations = _rank_addresses(dataframe, "destination_ip", limit)
    check_cancellation(cancel_requested)

    port_packets = dataframe.loc[
        dataframe["transport_protocol"].isin(["TCP", "UDP"])
    ].dropna(subset=["destination_port"])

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

    port_summary = (
        port_summary
        .sort_values(
            ["packet_count", "transport_protocol", "destination_port"],
            ascending=[False, True, True],
        )
        .head(limit)
    )
    check_cancellation(cancel_requested)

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
        "top_destinations": top_destinations,
        "top_destination_ports": top_destination_ports,
    }
