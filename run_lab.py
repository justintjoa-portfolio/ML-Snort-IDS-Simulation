from __future__ import annotations
import argparse, json, subprocess, sys, time
from pathlib import Path

def run(*cmd, check=True):
    print("+", " ".join(cmd))
    return subprocess.run(cmd, check=check, text=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sensor", choices=["ml", "snort"], default="ml")
    ap.add_argument("--benign", type=int, default=20)
    ap.add_argument("--attacks-each", type=int, default=5)
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()

    Path("results").mkdir(exist_ok=True)
    for p in Path("results").glob("*"):
        if p.is_file():
            p.unlink()

    profile = args.sensor
    try:
        run("docker", "compose", "--profile", profile, "up", "-d", "--build",
            "firewall", "app", "attacker", f"{profile if profile == 'snort' else 'ml-sensor'}")
        time.sleep(4)
        run("docker", "compose", "exec", "-T", "attacker",
            "python", "traffic.py", "--reset",
            "--benign", str(args.benign), "--attacks-each", str(args.attacks_each))
        time.sleep(2)
        if args.sensor == "ml":
            run("docker", "compose", "exec", "-T", "attacker",
                "python", "evaluate.py", "--alerts", "/results/ml_alerts.jsonl")
        else:
            print("\nSnort's alert_json format includes timestamps but is not normalized to ts_ns.")
            print("Run: python tools/normalize_snort.py results/snort/alert_json.txt")
            print("Then evaluate the normalized JSONL with attacker/evaluate.py.")
    finally:
        if not args.keep:
            run("docker", "compose", "--profile", profile, "down", check=False)

if __name__ == "__main__":
    main()
