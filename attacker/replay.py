from __future__ import annotations

import argparse
import json
import random
import socket
import time
from pathlib import Path
from typing import Any


def load_sample(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Sample must be a JSON object: {path}")
    return data


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Replay inert, attack-like JSON samples over UDP for IDS testing. "
            "This tool does not execute exploits or require a live application."
        )
    )
    parser.add_argument(
        "--sample-dir",
        default="/tmp/sample_data",
        help="Folder containing JSON sample files",
    )
    parser.add_argument("--target-ip", default="172.29.0.10")
    parser.add_argument("--target-port", type=int, default=8080)
    parser.add_argument("--delay-ms", type=float, default=100.0)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument(
        "--shuffle",
        action="store_true",
        help="Shuffle samples independently on each repeat",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=210,
        help="Random seed used with --shuffle",
    )
    parser.add_argument(
        "--runtime-output",
        default="/results/replay_runtime.json",
    )
    parser.add_argument(
        "--manifest-output",
        default="/results/replay_manifest.jsonl",
    )
    args = parser.parse_args()

    if args.repeat < 1:
        raise ValueError("--repeat must be at least 1")
    if args.delay_ms < 0:
        raise ValueError("--delay-ms cannot be negative")
    if not 1 <= args.target_port <= 65535:
        raise ValueError("--target-port must be between 1 and 65535")

    sample_dir = Path(args.sample_dir)
    if not sample_dir.is_dir():
        raise FileNotFoundError(f"Sample directory does not exist: {sample_dir}")

    sample_files = sorted(sample_dir.glob("*.json"))
    if not sample_files:
        raise RuntimeError(f"No JSON sample files found in: {sample_dir}")

    samples = [(path, load_sample(path)) for path in sample_files]
    rng = random.Random(args.seed)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent = 0
    category_counts: dict[str, int] = {}
    manifest_lines: list[str] = []

    start_ns = time.monotonic_ns()

    try:
        for repeat_index in range(args.repeat):
            current = samples.copy()
            if args.shuffle:
                rng.shuffle(current)

            for sample_file, sample in current:
                category = str(sample.get("category", "unknown"))
                message_id = str(sample.get("id", sample_file.stem))

                envelope = {
                    "schema_version": 1,
                    "message_id": message_id,
                    "repeat_index": repeat_index,
                    "sent_monotonic_ns": time.monotonic_ns(),
                    "sample": sample,
                }

                data = json.dumps(
                    envelope,
                    separators=(",", ":"),
                    ensure_ascii=False,
                ).encode("utf-8")

                sock.sendto(data, (args.target_ip, args.target_port))

                sent += 1
                category_counts[category] = category_counts.get(category, 0) + 1

                manifest_lines.append(
                    json.dumps(
                        {
                            "sequence": sent,
                            "message_id": message_id,
                            "category": category,
                            "file": sample_file.name,
                            "repeat_index": repeat_index,
                            "bytes_sent": len(data),
                        },
                        separators=(",", ":"),
                    )
                )

                print(
                    f"[{sent}] Sent {sample_file.name} "
                    f"({category}) to {args.target_ip}:{args.target_port}"
                )

                if args.delay_ms > 0:
                    time.sleep(args.delay_ms / 1000.0)
    finally:
        sock.close()

    end_ns = time.monotonic_ns()
    runtime_s = (end_ns - start_ns) / 1_000_000_000

    result = {
        "sample_directory": str(sample_dir),
        "files_per_repeat": len(sample_files),
        "repeat_count": args.repeat,
        "messages_sent": sent,
        "runtime_seconds": runtime_s,
        "messages_per_second": sent / runtime_s if runtime_s > 0 else None,
        "target": f"{args.target_ip}:{args.target_port}",
        "shuffle": args.shuffle,
        "seed": args.seed,
        "category_counts": category_counts,
        "safety_note": (
            "Samples are inert strings transported over UDP. "
            "No exploit logic is executed by this replay tool."
        ),
    }

    runtime_output = Path(args.runtime_output)
    runtime_output.parent.mkdir(parents=True, exist_ok=True)
    runtime_output.write_text(
        json.dumps(result, indent=2) + "\n",
        encoding="utf-8",
    )

    manifest_output = Path(args.manifest_output)
    manifest_output.parent.mkdir(parents=True, exist_ok=True)
    manifest_output.write_text(
        "\n".join(manifest_lines) + ("\n" if manifest_lines else ""),
        encoding="utf-8",
    )

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()