import math
import pandas as pd
import joblib
import numpy as np
from scapy.all import IP, TCP, UDP, sniff
from typing import Optional 

# ==========================================
# 1. Configuration & Model Loading
# ==========================================
MODEL_PATH = "ids_random_forest.joblib"

print(f"[*] Loading trained Random Forest model from '{MODEL_PATH}'...")
model = joblib.load(MODEL_PATH)
print("[+] Model loaded successfully. Ready to inspect live packets.")

# Must match FEATURE_COLUMNS from training EXACTLY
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

# ==========================================
# 2. Real-time Feature Extractor
# ==========================================
def compute_entropy(payload_bytes):
    """Calculates Shannon entropy of raw packet bytes (0.0 to 8.0)."""
    if not payload_bytes:
        return 0.0
    entropy = 0.0
    length = len(payload_bytes)
    counts = {}
    for b in payload_bytes:
        counts[b] = counts.get(b, 0) + 1
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return float(entropy)


def compute_printable_ratio(payload_bytes):
    """Calculates the ratio of printable ASCII characters in payload."""
    if not payload_bytes:
        return 0.0
    printable_count = sum(
        1 for b in payload_bytes if 32 <= b <= 126 or b in (9, 10, 13)
    )
    return float(printable_count / len(payload_bytes))


def extract_features(pkt):
    """
    Extracts the 12 features from a Scapy packet in the exact order
    and scale expected by the trained joblib model.
    """
    # Only process IP traffic
    if not pkt.haslayer(IP):
        return None

    # Base IP Layer metrics
    ip_len = float(len(pkt[IP]))
    ttl = float(pkt[IP].ttl)
    proto = float(pkt[IP].proto)

    # Transport Layer Ports & Flags
    dst_port = 0
    syn, ack, rst = 0, 0, 0
    window = 0.0

    if pkt.haslayer(TCP):
        dst_port = pkt[TCP].dport
        flags = str(pkt[TCP].flags)
        syn = 1 if "S" in flags else 0
        ack = 1 if "A" in flags else 0
        rst = 1 if "R" in flags else 0
        window = float(pkt[TCP].window)
    elif pkt.haslayer(UDP):
        dst_port = pkt[UDP].dport

    is_well_known_port = 1 if dst_port < 1024 else 0

    # Payload Analysis
    payload = bytes(pkt[IP].payload)
    payload_len = float(len(payload))
    has_payload = 1 if payload_len > 0 else 0

    # Payload content characteristics
    payload_entropy = compute_entropy(payload)
    printable_ratio = compute_printable_ratio(payload)

    # Return array matching FEATURE_COLUMNS order
    return [
        ip_len,
        ttl,
        proto,
        is_well_known_port,
        syn,
        ack,
        rst,
        window,
        has_payload,
        payload_len,
        payload_entropy,
        printable_ratio,
    ]


# ==========================================
# 3. Live Packet Handler & Sniffer
# ==========================================
def check_attack(model, pkt) -> Optional[float]:
    """Callback triggered on every captured network packet."""
    features = extract_features(pkt)
    print(f"Extracted features: {features}")

    if features is not None:
        feature_vector = pd.DataFrame(
            [features],
            columns=FEATURE_COLUMNS,
        )

        # Get binary classification (0 = BENIGN, 1 = ATTACK)
        prediction = model.predict(feature_vector)[0]
        
        # Get probability confidence score
        probabilities = model.predict_proba(feature_vector)[0]
        attack_confidence = probabilities[1] * 100

        # Log alerts
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst

        if prediction == 1:
            return attack_confidence
        return None


# ==========================================
# 4. Main Execution Loop
# ==========================================
if __name__ == "__main__":
    print("[*] Starting live packet sniffer... Press Ctrl+C to stop.")
    
    # Run sniffer across all interfaces (requires root/Sudo on Linux/macOS)
    # Filter for IP packets to keep parsing fast
    try:
        sniff(filter="ip", prn=check_attack, store=0)
    except KeyboardInterrupt:
        print("\n[*] Stopping packet sniffer. Goodbye!")
    except PermissionError:
        print("\n[!] Error: Live sniffing requires administrator/root privileges.")
        print("    Try running with: sudo python live_ids.py")