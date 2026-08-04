from __future__ import annotations

import math
from typing import Optional

import joblib
import pandas as pd
from scapy.all import IP, TCP, UDP, sniff


MODEL_PATH = "ids_random_forest.joblib"


FEATURE_COLUMNS = [
    "ip_len",
    "ttl",
    "proto",
    "is_well_known_port",
    "tcp_flags_syn",
    "tcp_flags_ack",
    "tcp_flags_rst",
    "tcp_window",
    "has_payload",
    "payload_len",
    "payload_entropy",
    "printable_ratio",
]



def compute_entropy(payload: bytes) -> float:
    if not payload:
        return 0.0

    counts: dict[int, int] = {}

    for value in payload:
        counts[value] = counts.get(value, 0) + 1

    length = len(payload)

    return float(
        -sum(
            (count / length) * math.log2(count / length)
            for count in counts.values()
        )
    )


def compute_printable_ratio(payload: bytes) -> float:
    if not payload:
        return 0.0

    printable_count = sum(
        1
        for value in payload
        if 32 <= value <= 126 or value in (9, 10, 13)
    )

    return float(printable_count / len(payload))


def get_application_payload(pkt) -> bytes:
    """Return only bytes above TCP or UDP, excluding transport headers."""

    if pkt.haslayer(TCP):
        return bytes(pkt[TCP].payload)

    if pkt.haslayer(UDP):
        return bytes(pkt[UDP].payload)

    return b""


def extract_features(pkt) -> Optional[list[float]]:
    if not pkt.haslayer(IP):
        return None

    ip_len = float(len(pkt[IP]))
    ttl = float(pkt[IP].ttl)
    proto = float(pkt[IP].proto)

    dst_port = 0
    syn = 0
    ack = 0
    rst = 0
    window = 0.0

    if pkt.haslayer(TCP):
        dst_port = int(pkt[TCP].dport)

        flags = int(pkt[TCP].flags)
        syn = int(bool(flags & 0x02))
        ack = int(bool(flags & 0x10))
        rst = int(bool(flags & 0x04))

        window = float(pkt[TCP].window)

    elif pkt.haslayer(UDP):
        dst_port = int(pkt[UDP].dport)

    is_well_known_port = int(0 < dst_port < 1024)

    payload = get_application_payload(pkt)
    payload_len = float(len(payload))
    has_payload = int(bool(payload))

    return [
        ip_len,
        ttl,
        proto,
        float(is_well_known_port),
        float(syn),
        float(ack),
        float(rst),
        window,
        float(has_payload),
        payload_len,
        compute_entropy(payload),
        compute_printable_ratio(payload),
    ]


def get_attack_probability(model, feature_vector: pd.DataFrame) -> float:
    probabilities = model.predict_proba(feature_vector)[0]

    try:
        attack_index = list(model.classes_).index(1)
    except ValueError as exc:
        raise RuntimeError(
            f"Model has no attack class 1; classes={model.classes_}"
        ) from exc

    return float(probabilities[attack_index])


def check_attack(model, pkt) -> Optional[float]:
    features = extract_features(pkt)

    if features is None:
        print("[SKIP] no IPv4 feature vector")
        return None

    transport = "UNKNOWN"
    src_port = 0
    dst_port = 0
    flags = "-"

    if pkt.haslayer(TCP):
        transport = "TCP"
        src_port = int(pkt[TCP].sport)
        dst_port = int(pkt[TCP].dport)
        flags = pkt[TCP].sprintf("%TCP.flags%")

    elif pkt.haslayer(UDP):
        transport = "UDP"
        src_port = int(pkt[UDP].sport)
        dst_port = int(pkt[UDP].dport)


    feature_vector = pd.DataFrame(
        [features],
        columns=FEATURE_COLUMNS,
    )

    prediction = int(model.predict(feature_vector)[0])
    attack_probability = get_attack_probability(
        model,
        feature_vector,
    )

    feature_map = dict(zip(FEATURE_COLUMNS, features))

    sample_id = int(pkt[IP].id)

    print(
        f"[MODEL] "
        f"sample_id={sample_id:03d} "
        f"{pkt[IP].src}:{src_port} -> "
        f"{pkt[IP].dst}:{dst_port} "
        f"transport={transport} "
        f"flags={flags!r} "
        f"prediction={prediction} "
        f"probability={attack_probability:.3f} "
        f"features={feature_map}"
    )

    return attack_probability

if __name__ == "__main__":
    print("[*] Starting live packet sniffer...")

    try:
        sniff(
            # Capture application traffic in both directions.
            filter="tcp port 8080",
            prn=check_attack,
            store=0,
        )
    except KeyboardInterrupt:
        print("\n[*] Stopping packet sniffer.")
    except PermissionError:
        print("\n[!] Live sniffing requires root privileges.")
