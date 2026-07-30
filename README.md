# Containerized IDS Benchmark Lab

## Architecture

```
attacker 172.28.0.10
       |
outside Docker network
       |
firewall/router 172.28.0.2 + 172.29.0.2
       |       \
       |        sensor sidecar shares firewall network namespace
       |        (Snort or ML, sees firewall eth0/eth1)
inside Docker network
       |
vulnerable app 172.29.0.10:8080
```

The firewall is an L3 router using Linux IP forwarding and iptables. It does
not NAT, so the detector sees the original attacker address. Snort does not
produce a packet stream for the firewall. In passive IDS mode, it captures
copies of packets from a Linux interface. In inline IPS mode, a DAQ returns
pass/drop verdicts while Snort sits in the forwarding path.

This starter uses **passive detection** for both Snort and ML. That makes the
comparison fair: identical traffic, identical interface vantage point, no
detector-induced packet drops, and an independent application oracle.

## Ground truth

`app/app.py` writes `/results/ground_truth.jsonl`. A positive label means the
application reports that the exploit actually changed protected state or
returned protected data. Merely sending an attack-looking request is not
counted as successful.

The three controlled lab vulnerabilities are:

1. SQL injection in `/login`
2. Path traversal in `/download`
3. Safe command-injection analogue in `/diagnostic`

The third vulnerability intentionally does **not** execute a shell. It exercises
the network detection pattern and changes protected lab state without turning
the container into a general command-execution target.

## Run the reference detector

```bash
python3 run_lab.py --sensor ml --benign 40 --attacks-each 10
```

Outputs:

- `results/sent_traffic.jsonl`: what was sent and request timing
- `results/ground_truth.jsonl`: whether each exploit truly succeeded
- `results/ml_alerts.jsonl`: detector alerts
- terminal: TP, FP, FN, TN, precision, recall, F1

## Run Snort 3

The first Snort build can be slow because it compiles Snort and LibDAQ:

```bash
python3 run_lab.py --sensor snort --benign 40 --attacks-each 10 --keep
```

Then inspect:

```bash
docker compose logs snort
ls results/snort
```

Depending on the exact Snort JSON filename/version, normalize it:

```bash
python3 tools/normalize_snort.py results/snort/alert_json.txt
docker compose exec -T attacker \
  python evaluate.py --alerts /results/snort/snort_alerts_normalized.jsonl
docker compose --profile snort down
```

## Replace the reference sensor with your ML model

Keep the alert contract:

```json
{"ts_ns": 123456789, "engine": "my-model", "family": "sql_injection",
 "src": "172.28.0.10", "dst": "172.29.0.10", "sport": 49152, "dport": 8080}
```

Inside `ml_sensor/detector.py`:

1. Reassemble TCP/HTTP before extracting features. Packet-local payload matching
   misses attacks split across TCP segments.
2. Extract the same feature vector used in training.
3. Call `predict_proba`.
4. Write one alert per flow/request above a fixed threshold.
5. Record inference latency and model version.

For rigorous evaluation, add the `X-Lab-Case-ID` value to the HTTP feature
pipeline and alert output. Then correlate by case ID instead of only by a time
window.

## Inline blocking later

Do not start the research comparison in inline mode. Blocking changes which
requests reach the app, so the two systems no longer receive equal experimental
inputs.

After detection benchmarking is stable, create a separate prevention experiment:

- Snort: AFPacket inline over an interface pair, or NFQUEUE if your built DAQ
  supports it.
- ML: queue forwarded packets with nftables/NFQUEUE and have a small verdict
  process return ACCEPT or DROP.
- Measure prevention rate, false-block rate, added latency, and throughput.

## Safety boundary

The Docker networks are `internal: true`; no ports are published to the host.
Keep the lab isolated. Do not reuse these intentionally vulnerable endpoints on
an Internet-accessible network.
