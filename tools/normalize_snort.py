from __future__ import annotations
import json, sys
from datetime import datetime
from pathlib import Path

src = Path(sys.argv[1])
dst = Path("/mnt/data") if False else src.with_name("snort_alerts_normalized.jsonl")
with src.open(errors="replace") as fin, dst.open("w") as fout:
    for line in fin:
        try:
            item = json.loads(line)
            raw = item.get("timestamp")
            if raw:
                # Snort timestamps commonly include an offset. Python handles ISO forms.
                item["ts_ns"] = int(datetime.fromisoformat(raw).timestamp() * 1e9)
            item["engine"] = "snort3"
            fout.write(json.dumps(item, sort_keys=True) + "\n")
        except Exception:
            continue
print(dst)
