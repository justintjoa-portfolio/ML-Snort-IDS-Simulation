from datetime import datetime
import joblib
from scapy.all import sniff, Ether, IP, IPv6, TCP, UDP, ICMP, Raw
from trained_ids import check_attack

OUTPUT = "/results/ml_alerts.txt"
MODEL_PATH = "/sensor/ids_random_forest.joblib"
THRESHHOLD = 0.5  # Confidence threshold for flagging a packet as malicious

model = joblib.load(MODEL_PATH)

def process_packet(pkt):
    #
    # TODO:
    # Replace this with ML inference
    #
    malicious = False
    attack_confidence = check_attack(model, pkt)
    print(f"Attack confidence: {attack_confidence}")
    if attack_confidence is not None and attack_confidence > THRESHHOLD:
        malicious = True

    if not malicious:
        return

    timestamp = datetime.now().strftime("%m/%d-%H:%M:%S.%f")[:-3]

    # Layer 2
    src_mac = pkt[Ether].src if Ether in pkt else "N/A"
    dst_mac = pkt[Ether].dst if Ether in pkt else "N/A"

    # Layer 3
    if IP in pkt:
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        network_proto = "IPv4"
    elif IPv6 in pkt:
        src_ip = pkt[IPv6].src
        dst_ip = pkt[IPv6].dst
        network_proto = "IPv6"
    else:
        src_ip = "N/A"
        dst_ip = "N/A"
        network_proto = "Unknown"

    # Layer 4
    if TCP in pkt:
        transport_proto = "TCP"
    elif UDP in pkt:
        transport_proto = "UDP"
    elif ICMP in pkt:
        transport_proto = "ICMP"
    else:
        transport_proto = "Unknown"

    protocol = f"{network_proto}/{transport_proto}"

    # Payload
    if Raw in pkt:
        try:
            payload = pkt[Raw].load.decode(errors="replace")
        except Exception:
            payload = repr(pkt[Raw].load)
    else:
        payload = ""

    line = (
        "[ALERT 🚨] Intrusion Detected! | "
        f"{timestamp} | "
        f"SRC_MAC={src_mac} | "
        f"DST_MAC={dst_mac} | "
        f"SRC_IP={src_ip} | "
        f"DST_IP={dst_ip} | "
        f"PROTO={protocol} | "
        f"PAYLOAD={payload}\n"
    )

    print(line, end="")

    with open(OUTPUT, "a") as f:
        f.write(line)





sniff(
    iface="eth0",
    prn=process_packet,
    store=False,
)