from __future__ import annotations

import argparse
import base64
import http.client
import json
import random
import socket
import time
import urllib.parse
from pathlib import Path
from typing import Any

from scapy.all import IP, TCP, UDP, Raw, send


def load_sample(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))

    if not isinstance(data, dict):
        raise ValueError(f"Sample must be a JSON object: {path}")

    return data


def build_packet_payload(spec: dict[str, Any], seed: int) -> bytes:
    kind = str(spec.get("kind", "text")).lower()
    value = spec.get("value", "")

    if kind == "text":
        data = str(value).encode("utf-8")

    elif kind == "hex":
        data = bytes.fromhex(str(value))

    elif kind == "base64":
        data = base64.b64decode(str(value), validate=True)

    elif kind == "random":
        size = int(spec.get("size", 64))

        if size < 0:
            raise ValueError("packet.data.size cannot be negative")

        data = random.Random(seed).randbytes(size)

    elif kind == "repeat":
        unit = str(value).encode("utf-8")
        size = int(spec.get("size", len(unit)))

        if size < 0:
            raise ValueError("packet.data.size cannot be negative")

        if unit:
            repetitions = (size + len(unit) - 1) // len(unit)
            data = (unit * repetitions)[:size]
        else:
            data = b""

    else:
        raise ValueError(f"Unsupported packet.data.kind: {kind}")

    requested_size = spec.get("size")

    if requested_size is not None and kind not in {"random", "repeat"}:
        size = int(requested_size)

        if size < 0:
            raise ValueError("packet.data.size cannot be negative")

        data = data[:size].ljust(size, b"A")

    return data


def send_packet_profile(
    target_ip: str,
    default_target_port: int,
    packet_spec: dict[str, Any],
    seed: int,
) -> str:
    protocol = str(packet_spec.get("protocol", "tcp")).lower()
    target_port = int(packet_spec.get("dst_port", default_target_port))
    source_port = int(
        packet_spec.get(
            "src_port",
            random.Random(seed).randint(32768, 60999),
        )
    )
    ttl = int(packet_spec.get("ttl", 64))
    send_ttl = min(ttl + 1, 255)
    ip_id = int(
        packet_spec.get(
            "ip_id",
            random.Random(seed + 1).randint(1, 65535),
        )
    )

    ip_layer = IP(
        dst=target_ip,
        ttl=send_ttl,
        id=ip_id,
    )

    if protocol == "tcp":
        flags = str(packet_spec.get("flags", "PA"))
        window = int(packet_spec.get("window", 64240))
        seq = int(
            packet_spec.get(
                "seq",
                random.Random(seed + 2).randint(0, 2**32 - 1),
            )
        )
        ack = int(packet_spec.get("ack", 0))

        transport = TCP(
            sport=source_port,
            dport=target_port,
            flags=flags,
            window=window,
            seq=seq,
            ack=ack,
        )

        transport_name = f"raw_tcp[{flags}]"

    elif protocol == "udp":
        transport = UDP(
            sport=source_port,
            dport=target_port,
        )

        transport_name = "raw_udp"

    else:
        raise ValueError(
            f"Unsupported packet protocol: {protocol}"
        )

    data_spec = packet_spec.get("data", {})

    if not isinstance(data_spec, dict):
        raise ValueError(
            "payload.packet.data must be an object"
        )

    data = build_packet_payload(
        data_spec,
        seed,
    )

    packet = ip_layer / transport

    if data:
        packet = packet / Raw(load=data)

    send(
        packet,
        verbose=False,
    )

    return transport_name


def send_raw_http(
    target_ip: str,
    target_port: int,
    raw_request: str,
    timeout: float,
) -> None:
    with socket.create_connection(
        (target_ip, target_port),
        timeout=timeout,
    ) as sock:
        sock.sendall(
            raw_request.encode("utf-8")
        )

        try:
            sock.settimeout(0.5)
            sock.recv(4096)
        except (
            socket.timeout,
            ConnectionResetError,
        ):
            pass


def send_structured_http(
    target_ip: str,
    target_port: int,
    payload: dict[str, Any],
    timeout: float,
) -> None:
    method = str(
        payload.get("method", "GET")
    ).upper()

    path = str(
        payload.get("path", "/")
    )

    query = payload.get("query")

    if isinstance(query, dict) and query:
        encoded_query = urllib.parse.urlencode(
            {
                str(key): str(value)
                for key, value in query.items()
            }
        )

        separator = "&" if "?" in path else "?"
        path = f"{path}{separator}{encoded_query}"

    headers_value = payload.get("headers", {})

    headers = (
        {
            str(key): str(value)
            for key, value in headers_value.items()
        }
        if isinstance(headers_value, dict)
        else {}
    )

    headers.setdefault(
        "Host",
        f"{target_ip}:{target_port}",
    )

    headers.setdefault(
        "User-Agent",
        "IDS-Lab-Replay/2.0",
    )

    headers.setdefault(
        "Connection",
        "close",
    )

    body_value = payload.get("body", "")
    body = (
        str(body_value)
        if body_value is not None
        else ""
    )

    if body and "Content-Type" not in headers:
        headers["Content-Type"] = (
            "application/x-www-form-urlencoded"
        )

    connection = http.client.HTTPConnection(
        target_ip,
        target_port,
        timeout=timeout,
    )

    try:
        connection.request(
            method,
            path,
            body=body.encode() if body else None,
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
    seed: int,
) -> str:
    payload = sample.get("payload")

    if not isinstance(payload, dict):
        raise ValueError(
            f"Sample {sample.get('id', '<unknown>')} "
            "has no payload object"
        )

    packet_spec = payload.get("packet")

    if isinstance(packet_spec, dict):
        return send_packet_profile(
            target_ip,
            target_port,
            packet_spec,
            seed,
        )

    raw_request = payload.get("raw")

    if isinstance(raw_request, str):
        send_raw_http(
            target_ip,
            target_port,
            raw_request,
            timeout,
        )

        return "raw_http"

    send_structured_http(
        target_ip,
        target_port,
        payload,
        timeout,
    )

    return "structured_http"


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Replay HTTP samples or one crafted packet "
            "per JSON file."
        )
    )

    parser.add_argument(
        "--sample-dir",
        default="/tmp/sample_data",
    )

    parser.add_argument(
        "--target-ip",
        default="172.29.0.10",
    )

    parser.add_argument(
        "--target-port",
        type=int,
        default=8080,
    )

    parser.add_argument(
        "--delay-ms",
        type=float,
        default=100.0,
    )

    parser.add_argument(
        "--repeat",
        type=int,
        default=1,
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=3.0,
    )

    parser.add_argument(
        "--shuffle",
        action="store_true",
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=210,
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

    sample_dir = Path(args.sample_dir)

    sample_files = sorted(
        sample_dir.glob("*.json")
    )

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

        for file_index, (sample_file, sample) in enumerate(current):
            category = str(
                sample.get("category", "unknown")
            )

            message_id = str(
                sample.get("id", sample_file.stem)
            )

            status = "sent"
            transport = "unknown"
            error = None

            send_start_ns = time.monotonic_ns()

            try:
                transport = send_sample(
                    args.target_ip,
                    args.target_port,
                    sample,
                    args.timeout,
                    (
                        args.seed
                        + repeat_index * len(samples)
                        + file_index
                    ),
                )

                sent += 1

                category_counts[category] = (
                    category_counts.get(category, 0) + 1
                )

            except Exception as exc:
                failed += 1
                status = "failed"
                error = (
                    f"{type(exc).__name__}: {exc}"
                )

            duration_ns = (
                time.monotonic_ns() - send_start_ns
            )

            entry = {
                "sequence": sent + failed,
                "message_id": message_id,
                "category": category,
                "file": sample_file.name,
                "repeat_index": repeat_index,
                "transport": transport,
                "status": status,
                "duration_ns": duration_ns,
            }

            if error:
                entry["error"] = error

            manifest_lines.append(
                json.dumps(
                    entry,
                    separators=(",", ":"),
                )
            )

            print(
                f"[{sent + failed}] "
                f"{status.upper()} "
                f"{sample_file.name} "
                f"({category}) "
                f"using {transport}"
            )

            if error:
                print(f"    Error: {error}")

            if args.delay_ms > 0:
                time.sleep(
                    args.delay_ms / 1000.0
                )

    runtime_s = (
        time.monotonic_ns() - start_ns
    ) / 1e9

    result = {
        "sample_directory": str(sample_dir),
        "files_per_repeat": len(sample_files),
        "repeat_count": args.repeat,
        "messages_sent": sent,
        "messages_failed": failed,
        "runtime_seconds": runtime_s,
        "messages_per_second": (
            sent / runtime_s
            if runtime_s
            else None
        ),
        "target_ip": args.target_ip,
        "default_target_port": args.target_port,
        "category_counts": category_counts,
        "note": (
            "Each packet-profile JSON emits exactly one "
            "crafted IP packet; legacy HTTP JSON remains "
            "supported."
        ),
    }

    runtime_output = Path(
        args.runtime_output
    )

    runtime_output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    runtime_output.write_text(
        json.dumps(result, indent=2) + "\n",
        encoding="utf-8",
    )

    manifest_output = Path(
        args.manifest_output
    )

    manifest_output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    manifest_output.write_text(
        "\n".join(manifest_lines) + "\n",
        encoding="utf-8",
    )

    print(
        json.dumps(
            result,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()