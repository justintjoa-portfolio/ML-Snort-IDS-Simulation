from __future__ import annotations

import argparse
import subprocess
import time
from pathlib import Path


def run(*cmd, check=True):
    print("+", " ".join(cmd))
    return subprocess.run(cmd, check=check, text=True)


def main():
    ap = argparse.ArgumentParser()

    ap.add_argument(
        "--ids",
        choices=["snort", "ml"],
        required=True,
        help="Which IDS to run."
    )

    ap.add_argument("--benign", type=int, default=20)
    ap.add_argument("--attacks-each", type=int, default=5)

    args = ap.parse_args()

    Path("results").mkdir(exist_ok=True)

    for p in Path("results").glob("*"):
        if p.is_file():
            p.unlink()

    # Pick which IDS service to start
    ids_service = "snort" if args.ids == "snort" else "ml-sensor"

    print(f"\nStarting {args.ids.upper()} IDS...\n")

    run(
        "docker", "compose",
        "--profile", args.ids,
        "up", "-d", "--build",
        "firewall",
        "app",
        "attacker",
        ids_service,
    )

    print("Waiting for containers to start...")
    time.sleep(5)

    print("\n==========================================")
    print("Experiment complete.")
    print(f"IDS: {args.ids}")
    print("Containers are STILL RUNNING.")
    print("==========================================")
    print()

    print("Useful commands:\n")

    print("View running containers:")
    print("  docker compose ps\n")

    if args.ids == "snort":
        print("Watch Snort logs:")
        print("  docker compose logs -f snort\n")
    else:
        print("Watch ML IDS logs:")
        print("  docker compose logs -f ml-sensor\n")

    print("View app logs:")
    print("  docker compose logs -f app\n")

    print("Enter the attacker:")
    print("  docker compose exec attacker sh\n")

    print("Enter the firewall:")
    print("  docker compose exec firewall sh\n")

    if args.ids == "snort":
        print("Enter Snort:")
        print("  docker compose exec snort sh\n")
    else:
        print("Enter the ML IDS:")
        print("  docker compose exec ml-sensor sh\n")

    print("When you're finished:")
    print("  docker compose down")


if __name__ == "__main__":
    main()