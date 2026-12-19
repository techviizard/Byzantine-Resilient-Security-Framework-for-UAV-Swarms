"""
Live dashboard for the UAV swarm project. Needs nothing to install (Python only).

Run (second PowerShell window, while the receiver is running):
    python dashboard\\app.py
It opens http://localhost:8000 in your browser and updates every second.

Options:
    --log data\\receiver_log.csv   which log file to show (default shown)
    --port 8000
    --replay                      play a finished log as if it were live
                                  (practice, or a backup demo if hardware fails)
    --round-s 1.0                 seconds per round in replay mode
    --host 0.0.0.0                also reachable from a phone on the same Wi-Fi
    --no-browser                  do not open the browser automatically

Examples:
    python dashboard\\app.py
    python dashboard\\app.py --log data\\hw_test1.csv --replay
"""
import argparse
import csv
import json
import os
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CFG = {}


def load_rounds(path):
    """Read the receiver log -> list of rounds, oldest first."""
    try:
        f = open(path, newline="")
    except FileNotFoundError:
        return []
    by_round, order = {}, []
    with f:
        rd = csv.reader(f)
        next(rd, None)                                     # header
        for row in rd:
            if len(row) != 7:
                continue                                   # half-written line
            try:
                rnd, node = int(row[0]), int(row[1])
                val = float(row[2]) if row[2] != "" else None
                trust = float(row[3])
                cons = float(row[5]) if row[5] != "" else None
                lat = float(row[6])
            except ValueError:
                continue
            if rnd not in by_round:
                by_round[rnd] = {"r": rnd, "consensus": cons, "latency": lat,
                                 "nodes": {}}
                order.append(rnd)
            by_round[rnd]["nodes"][str(node)] = {"v": val, "t": trust, "s": row[4]}
    rounds = [by_round[r] for r in order]
    if len(rounds) > 1:                                    # drop a round still being written
        width = max(len(r["nodes"]) for r in rounds)
        if len(rounds[-1]["nodes"]) < width:
            rounds.pop()
    return rounds


def build_payload(last):
    path = CFG["log"]
    rounds = load_rounds(path)
    available = len(rounds)
    replay = CFG["replay"]
    if replay:
        shown = int((time.time() - CFG["t0"]) / CFG["round_s"]) + 1
        rounds = rounds[:shown]
    node_ids = sorted({int(n) for r in rounds for n in r["nodes"]})

    events, prev = [], {}
    for r in rounds:                                       # status changes
        for n, d in r["nodes"].items():
            if n in prev and prev[n] != d["s"]:
                events.append({"r": r["r"], "node": int(n), "from": prev[n], "to": d["s"]})
            prev[n] = d["s"]

    try:
        age = time.time() - os.path.getmtime(path)
    except OSError:
        age = None
    lat = [r["latency"] for r in rounds[1:]]
    return {
        "log": os.path.basename(path),
        "replay": replay,
        "replay_total": available if replay else None,
        "age": age,
        "nodes": node_ids,
        "total_rounds": len(rounds),
        "avg_latency": (sum(lat) / len(lat)) if lat else None,
        "rounds": rounds[-last:],
        "events": events[-40:],
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):                          # keep the terminal quiet
        pass

    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                self._send(200, "text/html; charset=utf-8", f.read())
        elif url.path == "/data":
            q = parse_qs(url.query)
            last = max(10, min(1000, int(q.get("last", ["150"])[0])))
            self._send(200, "application/json",
                       json.dumps(build_payload(last)).encode())
        else:
            self._send(404, "text/plain", b"not found")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default=os.path.join(ROOT, "data", "receiver_log.csv"))
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--replay", action="store_true")
    ap.add_argument("--round-s", type=float, default=1.0)
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    CFG.update(log=a.log, replay=a.replay, round_s=a.round_s, t0=time.time())

    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    url = f"http://localhost:{a.port}"
    print(f"Dashboard running at {url}")
    print(f"Showing: {a.log}" + ("  (REPLAY mode)" if a.replay else ""))
    print("Press Ctrl+C to stop.")
    if not a.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()