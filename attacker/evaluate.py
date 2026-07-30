from __future__ import annotations
import argparse, json
from pathlib import Path

def load_jsonl(path):
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for line in p.read_text(errors="replace").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", required=True)
    ap.add_argument("--window-ms", type=float, default=1500)
    args = ap.parse_args()

    sent = load_jsonl("/results/sent_traffic.jsonl")
    truth = load_jsonl("/results/ground_truth.jsonl")
    alerts = load_jsonl(args.alerts)
    window = int(args.window_ms * 1_000_000)

    # Ground truth is exploit success, not merely "a malicious request was sent."
    truth_by_event = {e["event_id"]: e for e in truth}
    rows = []
    for case in sent:
        event = truth_by_event.get(case.get("response_event_id"))
        positive = bool(event and event.get("exploit_succeeded"))
        start, end = case["started_ns"], case["finished_ns"] + window
        detected = any(start <= int(a.get("ts_ns", 0)) <= end for a in alerts)
        rows.append((positive, detected, case["label"], case["attack"]))

    tp = sum(p and d for p,d,_,_ in rows)
    fp = sum((not p) and d for p,d,_,_ in rows)
    fn = sum(p and (not d) for p,d,_,_ in rows)
    tn = sum((not p) and (not d) for p,d,_,_ in rows)
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = 2*precision*recall/(precision+recall) if precision+recall else 0
    print(json.dumps({
        "TP": tp, "FP": fp, "FN": fn, "TN": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "note": "Temporal matching is a starter method; add case IDs/flow tuples for rigorous correlation."
    }, indent=2))

if __name__ == "__main__":
    main()
