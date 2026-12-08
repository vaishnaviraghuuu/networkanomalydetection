
import pandas as pd

FEATURE_COLUMNS = [
    "packet_size",
    "time_since_previous",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "is_tcp",
    "is_udp",
    "is_tls",
    "is_dns",
]


def extract_features(packets):
    """Convert TShark packet fields into model features."""

    packets = packets.copy()
    packets.columns = [
        str(column).strip().lower()
        for column in packets.columns
    ]

    required_columns = [
        "frame.len",
        "_ws.col.protocol",
        "frame.time_epoch",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
    ]

    for column in required_columns:
        if column not in packets.columns:
            packets[column] = None

    protocol = (
        packets["_ws.col.protocol"]
        .fillna("")
        .astype(str)
        .str.upper()
    )

    features = pd.DataFrame({
        "packet_size": pd.to_numeric(
            packets["frame.len"], errors="coerce"
        ).fillna(0),

        "time_since_previous": pd.to_numeric(
            packets["frame.time_epoch"], errors="coerce"
        ).diff().clip(lower=0).fillna(0),

        "tcp.srcport": pd.to_numeric(
            packets["tcp.srcport"], errors="coerce"
        ).fillna(0),

        "tcp.dstport": pd.to_numeric(
            packets["tcp.dstport"], errors="coerce"
        ).fillna(0),

        "udp.srcport": pd.to_numeric(
            packets["udp.srcport"], errors="coerce"
        ).fillna(0),

        "udp.dstport": pd.to_numeric(
            packets["udp.dstport"], errors="coerce"
        ).fillna(0),

        "is_tcp": protocol.str.contains(
            "TCP", regex=False
        ).astype(int),

        "is_udp": protocol.str.contains(
            r"UDP|QUIC|DNS", regex=True
        ).astype(int),

        "is_tls": protocol.str.contains(
            r"TLS|SSL|QUIC", regex=True
        ).astype(int),

        "is_dns": protocol.str.contains(
            "DNS", regex=False
        ).astype(int),
    })

    return features[FEATURE_COLUMNS].astype(float)
