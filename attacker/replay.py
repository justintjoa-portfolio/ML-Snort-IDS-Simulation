from __future__ import annotations

import argparse
import http.client
import json
import random
import socket
import time
import urllib.parse
from pathlib import Path
from typing import Any


def load_sample(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))

    if not isinstance(data, dict):
        raise ValueError(f"Sample must be a JSON object: {path}")

    return data


def send_raw_http(
    target_ip: str,
    target_port: int,
    raw_request: str,
    timeout: float,
) -> None:
    """
    Send an already-constructed HTTP request exactly as provided.

    This is required for cases such as request smuggling, where a high-level
    HTTP client might normalize or reject conflicting headers.
    """
    with socket.create_connection(
        (target_ip, target_port),
        timeout=timeout,
    ) as sock:
        sock.sendall(raw_request.encode("utf-8"))

        try:
            sock.settimeout(0.5)
            sock.recv(4096)
        except (socket.timeout, ConnectionResetError):
            pass


def send_structured_http(
    target_ip: str,
    target_port: int,
    payload: dict[str, Any],
    timeout: float,
) -> None:
    method = str(payload.get("method", "GET")).upper()
    path = str(payload.get("path", "/"))

    query = payload.get("query")
    if isinstance(query, dict) and query:
        encoded_query = urllib.parse.urlencode(
            {str(key): str(value) for key, value in query.items()}
        )
        separator = "&" if "?" in path else "?"
        path = f"{path}{separator}{encoded_query}"

    headers_value = payload.get("headers", {})
    headers: dict[str, str] = {}

    if isinstance(headers_value, dict):
        headers = {
            str(key): str(value)
            for key, value in headers_value.items()
        }

    headers.setdefault("Host", f"{target_ip}:{target_port}")
    headers.setdefault("User-Agent", "IDS-Lab-Replay/1.0")
    headers.setdefault("Connection", "close")

    body_value = payload.get("body", "")
    body = str(body_value) if body_value is not None else ""

    if body and "Content-Type" not in headers:
        headers["Content-Type"] = "application/x-www-form-urlencoded"

    connection = http.client.HTTPConnection(
        target_ip,
        target_port,
        timeout=timeout,
    )

    try:
        connection.request(
            method=method,
            url=path,
            body=body.encode("utf-8") if body else None,
            headers=headers,
        )

        response = connection.getresponse()
        response.read()
    finally:
        connection.close()


def send_sample(
    target_ip: str,
    target_port: int,
    sample: dict[str, Any],
    timeout: float,
) -> str:
    payload = sample.get("payload")

    if not isinstance(payload, dict):
        raise ValueError(
            f"Sample {sample.get('id', '<unknown>')} has no payload object"
        )

    raw_request = payload.get("raw")

    if isinstance(raw_request, str):
        send_raw_http(
            target_ip=target_ip,
            target_port=target_port,
            raw_request=raw_request,
            timeout=timeout,
        )
        return "raw_http"

    send_structured_http(
        target_ip=target_ip,
        target_port=target_port,
        payload=payload,
        timeout=timeout,
    )
    return "structured_http"


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Replay inert attack-like samples as actual HTTP requests "
            "for IDS testing."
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
    parser.add_argument("--timeout", type=float, default=3.0)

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

    if args.timeout <= 0:
        raise ValueError("--timeout must be greater than zero")

    if not 1 <= args.target_port <= 65535:
        raise ValueError("--target-port must be between 1 and 65535")

    sample_dir = Path(args.sample_dir)

    if not sample_dir.is_dir():
        raise FileNotFoundError(
            f"Sample directory does not exist: {sample_dir}"
        )

    sample_files = sorted(sample_dir.glob("*.json"))

    if not sample_files:
        raise RuntimeError(
            f"No JSON sample files found in: {sample_dir}"
        )

    samples = [
        (path, load_sample(path))
        for path in sample_files
    ]

    rng = random.Random(args.seed)

    sent = 0
    failed = 0
    category_counts: dict[str, int] = {}
    manifest_lines: list[str] = []

    start_ns = time.monotonic_ns()

    for repeat_index in range(args.repeat):
        current = samples.copy()

        if args.shuffle:
            rng.shuffle(current)

        for sample_file, sample in current:
            category = str(sample.get("category", "unknown"))
            message_id = str(
                sample.get("id", sample_file.stem)
            )

            send_start_ns = time.monotonic_ns()
            status = "sent"
            transport = "unknown"
            error: str | None = None

            try:
                transport = send_sample(
                    target_ip=args.target_ip,
                    target_port=args.target_port,
                    sample=sample,
                    timeout=args.timeout,
                )
                sent += 1
                category_counts[category] = (
                    category_counts.get(category, 0) + 1
                )
            except (
                OSError,
                ValueError,
                http.client.HTTPException,
            ) as exc:
                failed += 1
                status = "failed"
                error = str(exc)

            send_end_ns = time.monotonic_ns()

            manifest_entry = {
                "sequence": sent + failed,
                "message_id": message_id,
                "category": category,
                "file": sample_file.name,
                "repeat_index": repeat_index,
                "transport": transport,
                "status": status,
                "duration_ns": send_end_ns - send_start_ns,
            }

            if error is not None:
                manifest_entry["error"] = error

            manifest_lines.append(
                json.dumps(
                    manifest_entry,
                    separators=(",", ":"),
                )
            )

            print(
                f"[{sent + failed}] {status.upper()} "
                f"{sample_file.name} ({category}) "
                f"using {transport} to "
                f"{args.target_ip}:{args.target_port}"
            )

            if error:
                print(f"    Error: {error}")

            if args.delay_ms > 0:
                time.sleep(args.delay_ms / 1000.0)

    end_ns = time.monotonic_ns()
    runtime_s = (end_ns - start_ns) / 1_000_000_000

    result = {
        "sample_directory": str(sample_dir),
        "files_per_repeat": len(sample_files),
        "repeat_count": args.repeat,
        "messages_sent": sent,
        "messages_failed": failed,
        "runtime_seconds": runtime_s,
        "messages_per_second": (
            sent / runtime_s
            if runtime_s > 0
            else None
        ),
        "target": f"http://{args.target_ip}:{args.target_port}",
        "transport": "TCP/HTTP",
        "shuffle": args.shuffle,
        "seed": args.seed,
        "category_counts": category_counts,
        "safety_note": (
            "Samples contain inert attack markers and are transmitted "
            "as HTTP requests to the controlled lab application."
        ),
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

    manifest_output = Path(args.manifest_output)
    manifest_output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )
    manifest_output.write_text(
        "\n".join(manifest_lines)
        + ("\n" if manifest_lines else ""),
        encoding="utf-8",
    )

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()