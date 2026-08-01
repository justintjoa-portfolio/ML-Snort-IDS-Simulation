from __future__ import annotations

import argparse
import json
import socket
import time
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--sample-dir",
        default="/tmp/sample_data",
        help="Folder containing files to replay in alphabetical order",
    )
    parser.add_argument("--target-ip", default="172.29.0.10")
    parser.add_argument("--target-port", type=int, default=8080)
    parser.add_argument("--delay-ms", type=float, default=100.0)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument(
        "--runtime-output",
        default="/results/replay_runtime.json",
    )
    args = parser.parse_args()

    sample_dir = Path(args.sample_dir)

    if not sample_dir.is_dir():
        raise FileNotFoundError(
            f"Sample directory does not exist: {sample_dir}"
        )

    sample_files = sorted(
        path
        for path in sample_dir.iterdir()
        if path.is_file()
    )

    if not sample_files:
        raise RuntimeError(
            f"No sample files found in: {sample_dir}"
        )

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    sent = 0
    start_ns = time.monotonic_ns()

    for _ in range(args.repeat):
        for sample_file in sample_files:
            payload = sample_file.read_text(
                encoding="utf-8",
                errors="replace",
            )

            envelope = {
                "message_id": sample_file.stem,
                "payload": payload,
            }

            data = json.dumps(
                envelope,
                separators=(",", ":"),
            ).encode("utf-8")

            sock.sendto(
                data,
                (args.target_ip, args.target_port),
            )

            sent += 1

            print(
                f"Sent {sample_file.name} "
                f"to {args.target_ip}:{args.target_port}"
            )

            if args.delay_ms > 0:
                time.sleep(args.delay_ms / 1000.0)

    end_ns = time.monotonic_ns()
    runtime_s = (end_ns - start_ns) / 1_000_000_000

    result = {
        "sample_directory": str(sample_dir),
        "files_per_repeat": len(sample_files),
        "repeat_count": args.repeat,
        "messages_sent": sent,
        "runtime_seconds": runtime_s,
        "messages_per_second": (
            sent / runtime_s if runtime_s > 0 else None
        ),
        "target": f"{args.target_ip}:{args.target_port}",
    }

    runtime_output = Path(args.runtime_output)
    runtime_output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )
    runtime_output.write_text(
        json.dumps(result, indent=2) + "\n",
        encoding="utf-8",
    )

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()