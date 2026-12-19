"""
Pretend UAV boards, for testing the receiver and dashboard on ONE laptop
without any hardware.  Sends the same encrypted 29-byte packets as the ESP32.

Run (third terminal, after starting the receiver):
    python ground_station\\fake_nodes.py
    python ground_station\\fake_nodes.py --lie-after 20 --lie-for 25

Node 3 starts lying after --lie-after seconds (default 15) and goes honest
again after --lie-for more seconds (default: keeps lying).
Do NOT run this while the real boards are on: they use the same node IDs.
"""
import argparse
import os
import random
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from secure_packet import build_packet  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", type=int, default=5005)
ap.add_argument("--nodes", type=int, default=3)
ap.add_argument("--lie-after", type=float, default=15.0, help="seconds until node N starts lying")
ap.add_argument("--lie-for", type=float, default=None, help="seconds the lie lasts (default: forever)")
ap.add_argument("--lie-offset", type=float, default=20.0)
ap.add_argument("--interval", type=float, default=0.5)
a = ap.parse_args()

t0 = time.time()
liar = a.nodes


def run(n):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    key = bytes([n] * 16)                         # same demo keys as the receiver
    ctr = int(time.time() * 2) + 100 + n          # always higher than any earlier run
    time.sleep(random.uniform(0, a.interval))     # boards are not in sync
    while True:
        el = time.time() - t0
        v = 50.0 + random.randint(-50, 50) / 100
        lying = (n == liar and el >= a.lie_after and
                 (a.lie_for is None or el < a.lie_after + a.lie_for))
        if lying:
            v += a.lie_offset
        sock.sendto(build_packet(key, n, ctr, v, int(el * 1000)), (a.host, a.port))
        ctr += 1
        time.sleep(a.interval + random.uniform(-0.03, 0.03))


print(f"Sending fake packets from {a.nodes} nodes to {a.host}:{a.port}. Ctrl+C to stop.")
print(f"Node {liar} starts lying after {a.lie_after:.0f} s"
      + (f" for {a.lie_for:.0f} s." if a.lie_for else "."))
for n in range(1, a.nodes + 1):
    threading.Thread(target=run, args=(n,), daemon=True).start()
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    print("Stopped.")