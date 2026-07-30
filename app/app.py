from __future__ import annotations
from flask import Flask, request, jsonify
from pathlib import Path
import hashlib, json, os, sqlite3, subprocess, time, uuid

app = Flask(__name__)
RESULTS = Path("/results")
EVENTS = RESULTS / "ground_truth.jsonl"
TOKEN = os.environ.get("LAB_TOKEN", "FLAG{lab}")
DB = "/tmp/lab.db"

def emit(kind: str, success: bool, details: dict) -> str:
    event_id = str(uuid.uuid4())
    event = {
        "event_id": event_id,
        "ts_ns": time.time_ns(),
        "kind": kind,
        "exploit_succeeded": success,
        "source_ip": request.remote_addr,
        "method": request.method,
        "path": request.full_path,
        "details": details,
    }
    RESULTS.mkdir(exist_ok=True)
    with EVENTS.open("a") as f:
        f.write(json.dumps(event, sort_keys=True) + "\n")
    return event_id

def init_db() -> None:
    con = sqlite3.connect(DB)
    con.executescript("""
      DROP TABLE IF EXISTS users;
      CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, secret TEXT);
      INSERT INTO users(username,password,secret)
      VALUES ('alice','correct-horse','normal-user'),
             ('admin','lab-admin-password','FLAG{sql_injection_success}');
    """)
    con.commit()
    con.close()

init_db()

@app.get("/")
def index():
    return jsonify(service="customer-demo", status="ok")

@app.get("/products")
def products():
    # Benign endpoint for normal traffic and latency measurements.
    q = request.args.get("q", "")
    return jsonify(query=q, products=["sensor", "gateway", "ecu"])

@app.post("/login")
def login():
    # Intentionally vulnerable SQL construction, isolated to this lab.
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    sql = f"SELECT username, secret FROM users WHERE username='{username}' AND password='{password}'"
    try:
        row = sqlite3.connect(DB).execute(sql).fetchone()
    except sqlite3.Error as exc:
        emit("sql_error", False, {"error": str(exc)})
        return jsonify(ok=False), 400

    injected = any(x in (username + " " + password).lower()
                   for x in ["' or ", "--", " union ", "/*"])
    success = row is not None and injected
    event_id = emit("sql_injection", success, {
        "authenticated_as": row[0] if row else None,
        "proof_sha256": hashlib.sha256(row[1].encode()).hexdigest() if success else None,
    })
    return jsonify(ok=bool(row), user=row[0] if row else None,
                   secret=row[1] if success else None, event_id=event_id)

@app.get("/download")
def download():
    # Intentionally vulnerable path traversal, constrained to lab-created files.
    name = request.args.get("file", "readme.txt")
    lab_root = Path("/tmp/customer_data")
    lab_root.mkdir(exist_ok=True)
    (lab_root / "readme.txt").write_text("customer documentation\n")
    Path("/tmp/lab_secret.txt").write_text("FLAG{path_traversal_success}\n")
    requested = lab_root / name
    try:
        data = requested.read_text()
    except (OSError, UnicodeError):
        return jsonify(ok=False), 404
    escaped = not requested.resolve().is_relative_to(lab_root.resolve())
    event_id = emit("path_traversal", escaped, {
        "requested": name,
        "returned_sha256": hashlib.sha256(data.encode()).hexdigest(),
    })
    return jsonify(ok=True, data=data, event_id=event_id)

@app.post("/diagnostic")
def diagnostic():
    # A safe command-injection analogue: the vulnerable parser accepts a
    # separator and changes protected application state, but never invokes a shell.
    host = request.form.get("host", "")
    injected = any(sep in host for sep in [";", "&&", "|", "`", "$("])
    marker = Path("/tmp/diagnostic_compromised")
    if injected:
        marker.write_text(TOKEN)
    event_id = emit("command_injection_simulated", injected, {
        "state_changed": marker.exists(),
        "proof_sha256": hashlib.sha256(TOKEN.encode()).hexdigest() if injected else None,
    })
    return jsonify(ok=True, ping_target=host.split(";")[0], compromised=injected,
                   event_id=event_id)

@app.get("/oracle")
def oracle():
    # Independent truth source for the experiment. Do not expose this in a
    # real application; it exists to label benchmark outcomes.
    events = []
    if EVENTS.exists():
        events = [json.loads(line) for line in EVENTS.read_text().splitlines() if line]
    return jsonify(events=events)

@app.post("/reset")
def reset():
    EVENTS.unlink(missing_ok=True)
    Path("/tmp/diagnostic_compromised").unlink(missing_ok=True)
    init_db()
    return jsonify(ok=True)

app.run(host="0.0.0.0", port=8080, threaded=True)
