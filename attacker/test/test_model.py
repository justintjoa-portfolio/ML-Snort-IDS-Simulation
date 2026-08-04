from __future__ import annotations

import argparse
import base64
import json
import math
import random
from pathlib import Path
from typing import Any

import joblib
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
)


FEATURE_COLUMNS = [
    "ip_len",
    "ttl",
    "proto",
    "is_well_known_port",
    "tcp_flags_syn",
    "tcp_flags_ack",
    "tcp_flags_rst",
    "tcp_window",
    "has_payload",
    "payload_len",
    "payload_entropy",
    "printable_ratio",
]


def compute_entropy(payload: bytes) -> float:
    if not payload:
        return 0.0

    counts: dict[int, int] = {}

    for value in payload:
        counts[value] = counts.get(value, 0) + 1

    length = len(payload)

    return float(
        -sum(
            (count / length) * math.log2(count / length)
            for count in counts.values()
        )
    )


def compute_printable_ratio(payload: bytes) -> float:
    if not payload:
        return 0.0

    printable_count = sum(
        1
        for value in payload
        if 32 <= value <= 126 or value in (9, 10, 13)
    )

    return float(printable_count / len(payload))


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


def load_sample(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))

    if not isinstance(data, dict):
        raise ValueError(f"Sample must be a JSON object: {path}")

    return data


def extract_features_from_json(
    sample: dict[str, Any],
    seed: int,
) -> list[float]:
    payload = sample.get("payload")

    if not isinstance(payload, dict):
        raise ValueError("Sample has no payload object")

    packet = payload.get("packet")

    if not isinstance(packet, dict):
        raise ValueError(
            "Sample does not contain payload.packet; "
            "this script expects packet-profile JSON files"
        )

    protocol_name = str(packet.get("protocol", "tcp")).lower()

    if protocol_name == "tcp":
        proto = 6
        transport_header_len = 20
    elif protocol_name == "udp":
        proto = 17
        transport_header_len = 8
    else:
        raise ValueError(
            f"Unsupported packet protocol: {protocol_name}"
        )

    dst_port = int(packet.get("dst_port", 8080))
    ttl = int(packet.get("ttl", 64))

    flags = str(packet.get("flags", "")) if proto == 6 else ""

    syn = int("S" in flags)
    ack = int("A" in flags)
    rst = int("R" in flags)

    window = (
        float(packet.get("window", 0))
        if proto == 6
        else 0.0
    )

    data_spec = packet.get("data", {})

    if not isinstance(data_spec, dict):
        raise ValueError("payload.packet.data must be an object")

    application_payload = build_packet_payload(
        data_spec,
        seed,
    )

    payload_len = len(application_payload)
    has_payload = int(payload_len > 0)

    ip_header_len = 20
    ip_len = ip_header_len + transport_header_len + payload_len

    is_well_known_port = int(0 < dst_port < 1024)

    return [
        float(ip_len),
        float(ttl),
        float(proto),
        float(is_well_known_port),
        float(syn),
        float(ack),
        float(rst),
        float(window),
        float(has_payload),
        float(payload_len),
        compute_entropy(application_payload),
        compute_printable_ratio(application_payload),
    ]


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Load packet-profile JSON files, convert each one into "
            "the 12 IDS features, and run the trained model directly."
        )
    )

    parser.add_argument(
        "--model",
        default="../../ml_sensor/ids_random_forest.joblib",
        help="Path to the trained joblib model",
    )

    parser.add_argument(
        "--sample-dir",
        default="../sample_data",
        help="Directory containing packet-profile JSON files",
    )

    parser.add_argument(
        "--output",
        default="offline_model_results.csv",
        help="CSV output path",
    )

    parser.add_argument(
        "--threshold",
        type=float,
        default=0.7,
        help=(
            "Probability threshold used for the threshold-based "
            "prediction column"
        ),
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=210,
        help="Seed used to reproduce random packet payload bytes",
    )

    parser.add_argument(
        "--top",
        type=int,
        default=20,
        help="Number of highest-probability rows to print",
    )

    args = parser.parse_args()

    if not 0.0 <= args.threshold <= 1.0:
        raise ValueError("--threshold must be between 0 and 1")

    model_path = Path(args.model)
    sample_dir = Path(args.sample_dir)
    output_path = Path(args.output)

    if not model_path.is_file():
        raise FileNotFoundError(
            f"Model file does not exist: {model_path}"
        )

    if not sample_dir.is_dir():
        raise FileNotFoundError(
            f"Sample directory does not exist: {sample_dir}"
        )

    sample_files = sorted(sample_dir.glob("*.json"))

    if not sample_files:
        raise RuntimeError(
            f"No JSON files found in: {sample_dir}"
        )

    model = joblib.load(model_path)

    print("Model classes:", model.classes_)
    print("Expected features:", model.n_features_in_)
    print(
        "Stored feature names:",
        getattr(model, "feature_names_in_", None),
    )

    if int(model.n_features_in_) != len(FEATURE_COLUMNS):
        raise RuntimeError(
            f"Model expects {model.n_features_in_} features, "
            f"but this script provides {len(FEATURE_COLUMNS)}"
        )

    try:
        attack_index = list(model.classes_).index(1)
    except ValueError as exc:
        raise RuntimeError(
            f"Model has no class 1; classes={model.classes_}"
        ) from exc

    rows: list[dict[str, Any]] = []

    for index, path in enumerate(sample_files):
        sample = load_sample(path)

        features = extract_features_from_json(
            sample,
            seed=args.seed + index,
        )

        frame = pd.DataFrame(
            [features],
            columns=FEATURE_COLUMNS,
        )

        model_prediction = int(model.predict(frame)[0])
        probabilities = model.predict_proba(frame)[0]
        attack_probability = float(
            probabilities[attack_index]
        )

        threshold_prediction = int(
            attack_probability >= args.threshold
        )

        labels = sample.get("labels", {})
        malicious_value = (
            labels.get("malicious")
            if isinstance(labels, dict)
            else None
        )

        ground_truth = (
            int(bool(malicious_value))
            if malicious_value is not None
            else None
        )

        row: dict[str, Any] = {
            "file": path.name,
            "message_id": sample.get("id", path.stem),
            "category": sample.get("category", "unknown"),
            "ground_truth": ground_truth,
            "model_prediction": model_prediction,
            "threshold_prediction": threshold_prediction,
            "attack_probability": attack_probability,
        }

        row.update(
            dict(zip(FEATURE_COLUMNS, features))
        )

        if ground_truth is not None:
            if ground_truth == 1 and threshold_prediction == 1:
                result = "TP"
            elif ground_truth == 0 and threshold_prediction == 0:
                result = "TN"
            elif ground_truth == 0 and threshold_prediction == 1:
                result = "FP"
            else:
                result = "FN"

            row["result"] = result

        rows.append(row)

    results = pd.DataFrame(rows)

    results = results.sort_values(
        "attack_probability",
        ascending=False,
    ).reset_index(drop=True)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    results.to_csv(
        output_path,
        index=False,
    )

    print(
        f"\nLoaded {len(results)} JSON samples."
    )

    print(
        f"Maximum attack probability: "
        f"{results['attack_probability'].max():.6f}"
    )

    print(
        f"Minimum attack probability: "
        f"{results['attack_probability'].min():.6f}"
    )

    print(
        f"Model.predict attack count: "
        f"{int((results['model_prediction'] == 1).sum())}"
    )

    print(
        f"Threshold attack count at {args.threshold:.3f}: "
        f"{int((results['threshold_prediction'] == 1).sum())}"
    )

    print(
        f"\nTop {min(args.top, len(results))} "
        "highest-probability samples:\n"
    )

    display_columns = [
        "file",
        "category",
        "ground_truth",
        "model_prediction",
        "threshold_prediction",
        "attack_probability",
        "result",
    ]

    existing_display_columns = [
        column
        for column in display_columns
        if column in results.columns
    ]

    print(
        results.head(args.top)[
            existing_display_columns
        ].to_string(index=False)
    )

    labeled = results[
        results["ground_truth"].notna()
    ].copy()

    if not labeled.empty:
        y_true = labeled["ground_truth"].astype(int)
        y_pred = labeled["threshold_prediction"].astype(int)

        matrix = confusion_matrix(
            y_true,
            y_pred,
            labels=[0, 1],
        )

        tn, fp, fn, tp = matrix.ravel()

        print("\nConfusion matrix using threshold:")
        print(f"TN={tn} FP={fp}")
        print(f"FN={fn} TP={tp}")

        print(
            f"\nAccuracy:  "
            f"{accuracy_score(y_true, y_pred):.4f}"
        )

        print(
            f"Precision: "
            f"{precision_score(y_true, y_pred, zero_division=0):.4f}"
        )

        print(
            f"Recall:    "
            f"{recall_score(y_true, y_pred, zero_division=0):.4f}"
        )

        print(
            f"F1 score:  "
            f"{f1_score(y_true, y_pred, zero_division=0):.4f}"
        )

        false_positive_rate = (
            fp / (fp + tn)
            if (fp + tn) > 0
            else 0.0
        )

        false_negative_rate = (
            fn / (fn + tp)
            if (fn + tp) > 0
            else 0.0
        )

        print(
            f"False-positive rate: "
            f"{false_positive_rate:.4f}"
        )

        print(
            f"False-negative rate: "
            f"{false_negative_rate:.4f}"
        )

        print("\nClassification report:")
        print(
            classification_report(
                y_true,
                y_pred,
                labels=[0, 1],
                target_names=["benign", "malicious"],
                zero_division=0,
            )
        )

    print(f"Full results written to: {output_path}")


if __name__ == "__main__":
    main()