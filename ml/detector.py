from __future__ import annotations
import argparse, json, re, time
from pathlib import Path
from urllib.parse import unquote_plus
from scapy.all import sniff, TCP, Raw, IP

# This is deliberately a reference detector, not the final ML model.
# Replace score_payload() with model.predict_proba(features).
PATTERNS = [
    ("sql_injection", re.compile(rb"(?i)(%27|'|\+)(?:\s|%20|\+)*(?:or|union)(?:\s|%20|\+)")),
    ("path_traversal", re.compile(rb"(?i)(\.\./|%2e%2e%2f|%252e%252e)")),
    ("command_injection", re.compile(rb"(?i)(;|%3b|&&|%26%26|\|\||%7c)")),
]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--interface", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()
    output = Path(args.output)
    output.parent.mkdir(exist_ok=True)
    output.unlink(missing_ok=True)

    def inspect(pkt):
        if IP not in pkt or TCP not in pkt or Raw not in pkt:
            return
        if pkt[TCP].dport != 8080:
            return
        payload = bytes(pkt[Raw].load)
        for family, pattern in PATTERNS:
            if pattern.search(payload):
                alert = {
                    "ts_ns": time.time_ns(),
                    "engine": "reference-python-sensor",
                    "family": family,
                    "src": pkt[IP].src,
                    "dst": pkt[IP].dst,
                    "sport": int(pkt[TCP].sport),
                    "dport": int(pkt[TCP].dport),
                }
                with output.open("a") as f:
                    f.write(json.dumps(alert, sort_keys=True) + "\n")
                print(json.dumps(alert), flush=True)
                break

    sniff(iface=args.interface, filter="tcp port 8080", prn=inspect, store=False)

if __name__ == "__main__":
    main()
