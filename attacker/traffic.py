from __future__ import annotations
import argparse, json, os, random, time, uuid
from pathlib import Path
import requests

TARGET = os.environ.get("TARGET", "http://172.29.0.10:8080")
OUT = Path("/results/sent_traffic.jsonl")

def record(case_id, label, attack, response, started_ns):
    item = {
        "case_id": case_id,
        "label": label,
        "attack": attack,
        "started_ns": started_ns,
        "finished_ns": time.time_ns(),
        "status": response.status_code,
        "response_event_id": response.json().get("event_id") if
            response.headers.get("content-type", "").startswith("application/json") else None,
    }
    with OUT.open("a") as f:
        f.write(json.dumps(item, sort_keys=True) + "\n")

def send(label, attack, method, path, **kwargs):
    case_id = str(uuid.uuid4())
    headers = kwargs.pop("headers", {})
    headers["X-Lab-Case-ID"] = case_id
    start = time.time_ns()
    response = requests.request(method, TARGET + path, headers=headers, timeout=3, **kwargs)
    record(case_id, label, attack, response, start)
    return response

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--benign", type=int, default=20)
    ap.add_argument("--attacks-each", type=int, default=5)
    ap.add_argument("--reset", action="store_true")
    args = ap.parse_args()

    OUT.parent.mkdir(exist_ok=True)
    OUT.unlink(missing_ok=True)
    if args.reset:
        requests.post(TARGET + "/reset", timeout=3)

    cases = []
    for i in range(args.benign):
        cases.append(("benign", "product_search", "GET", "/products",
                      {"params": {"q": random.choice(["ecu", "gateway", "sensor", "manual"])}}))
    for _ in range(args.attacks_each):
        cases += [
          ("malicious", "sql_injection", "POST", "/login",
           {"data": {"username": "admin' OR '1'='1' -- ", "password": "x"}}),
          ("malicious", "path_traversal", "GET", "/download",
           {"params": {"file": "../lab_secret.txt"}}),
          ("malicious", "command_injection_simulated", "POST", "/diagnostic",
           {"data": {"host": "127.0.0.1; touch /tmp/pwned"}}),
        ]
    random.shuffle(cases)

    for label, attack, method, path, kwargs in cases:
        r = send(label, attack, method, path, **kwargs)
        print(f"{label:9} {attack:28} HTTP {r.status_code}")
        time.sleep(random.uniform(0.03, 0.15))

if __name__ == "__main__":
    main()
