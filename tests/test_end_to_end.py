"""
Run:  python tests/test_end_to_end.py
Runs the whole ground-station pipeline (verify -> trust -> consensus -> log)
against every attack, plus a UDP loopback test.
"""
import csv
import os
import socket
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ground_station"))
from receiver import run_simulation, UDPSource, demo_keys, LOG_HEADER  # noqa: E402
from secure_packet import build_packet, Receiver  # noqa: E402

results = []


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}")


def main():
    tmp = tempfile.mkdtemp()
    log = os.path.join(tmp, "log.csv")

    for attack in ("false", "conflicting"):
        s = run_simulation(attack, 4, log_path=log)
        check(f"4 nodes, {attack}: framework error < 1.0",
              s["err_framework"] < 1.0, f"({s['err_framework']:.2f})")
        check(f"4 nodes, {attack}: beats authentication-only",
              s["err_framework"] < s["err_auth_only"] / 2,
              f"({s['err_framework']:.2f} vs {s['err_auth_only']:.2f})")
        check(f"4 nodes, {attack}: liar flagged within 10 rounds",
              4 in s["detect_delay"] and s["detect_delay"][4] <= 10,
              f"({s['detect_delay']})")
        check(f"4 nodes, {attack}: no honest node flagged",
              not s["false_flags"], f"({s['false_flags']})")

    s = run_simulation("false", 3, log_path=log)
    check("3 nodes, false data: framework error < 1.0",
          s["err_framework"] < 1.0, f"({s['err_framework']:.2f})")
    check("3 nodes, false data: liar flagged, no honest flagged",
          3 in s["detect_delay"] and not s["false_flags"])

    s = run_simulation("silent", 4, log_path=log)
    check("silent node: flagged, consensus accurate",
          4 in s["detect_delay"] and s["err_framework"] < 1.0)

    s = run_simulation("replay", 4, log_path=log)
    check("replay: packets rejected", s["rejected"].get("replay", 0) > 100,
          f"({s['rejected']})")
    check("replay: consensus accurate, honest nodes not flagged",
          s["err_framework"] < 1.0 and not s["false_flags"])

    s = run_simulation("tamper", 4, log_path=log)
    check("tamper: packets rejected", s["rejected"].get("tamper", 0) > 100,
          f"({s['rejected']})")
    check("tamper: consensus accurate, honest nodes not flagged",
          s["err_framework"] < 1.0 and not s["false_flags"])

    run_simulation("false", 4, log_path=log)
    with open(log) as f:
        rows = list(csv.reader(f))
    check("log header matches agreed format", rows[0] == LOG_HEADER)
    check("log has one row per node per round", len(rows) - 1 == 200 * 4,
          f"({len(rows) - 1} rows)")

    # ---- UDP loopback: 3 real datagrams through a real socket ----
    keys = demo_keys([1, 2, 3])
    src = UDPSource(50555, round_ms=400)

    def sender():
        time.sleep(0.1)
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for n in (1, 2, 3):
            c.sendto(build_packet(keys[n], n, 1, 50.0 + n, 1),
                     ("127.0.0.1", 50555))
    threading.Thread(target=sender).start()
    pk = src.packets(0)
    rx = Receiver(keys)
    check("UDP: 3 packets received over a real socket", len(pk) == 3,
          f"({len(pk)})")
    check("UDP: all 3 verify OK", all(rx.verify(p)[0] == "ok" for p in pk))

    print(f"\n{sum(results)}/{len(results)} checks passed")
    return all(results)


if __name__ == "__main__":
    sys.exit(0 if main() else 1)