"""
Ground-station receiver: packets in -> verify -> trust -> consensus -> CSV log.

Packet sources (pick one with --source):
  sim     simulated UAVs with attacks (works now, no hardware needed)
  udp     real packets over Wi-Fi/UDP (ESP32 nodes)
  serial  real packets over a serial/UART radio link (STM32 nodes)
          NOTE: serial is untested with hardware; see SerialSource.

Examples:
  python ground_station/receiver.py --source sim --attack false
  python ground_station/receiver.py --source sim --attack replay --nodes 3
  python ground_station/receiver.py --source udp --port 5005 --nodes 3
  python ground_station/receiver.py --source serial --serial-port COM5 --nodes 3

Log (data/receiver_log.csv), one row per node per round:
  round,node_id,reported_value,trust_score,status,consensus_value,latency_ms
Status: ok | suspect | malicious | silent | replay | tamper
"""
import argparse
import csv
import json
import os
import socket
import sys
import time
from collections import Counter

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from secure_packet import build_packet, Receiver, PACKET_LEN  # noqa: E402
from consensus import TrustEngine  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_HEADER = ["round", "node_id", "reported_value", "trust_score",
              "status", "consensus_value", "latency_ms"]


# ------------------------------------------------------------------ keys
def demo_keys(node_ids):
    """DEMO ONLY: key = node id repeated 16 times. Never use for a real demo."""
    return {n: bytes([n] * 16) for n in node_ids}


def load_keys(path):
    """keys.json format: {"1": "<32 hex chars>", "2": "...", ...}
    Keep this file OUT of GitHub (it is in .gitignore)."""
    with open(path) as f:
        return {int(k): bytes.fromhex(v) for k, v in json.load(f).items()}


# --------------------------------------------------------------- sources
class SimulatedSource:
    """Simulated UAVs. Malicious nodes use VALID keys for 'false' and
    'conflicting' (so crypto cannot catch them, only trust can)."""

    def __init__(self, keys, malicious, attack="false", attack_start=50,
                 noise_std=0.5, seed=1, loss=0.0, lie=20.0):
        self.lie = lie                   # offset added by 'false' attackers
        self.loss = loss                 # probability a packet is lost
        self.keys, self.malicious = keys, set(malicious)
        self.attack, self.attack_start = attack, attack_start
        self.noise_std = noise_std
        self.rng = np.random.default_rng(seed)
        self.last_pkt = {}

    @staticmethod
    def truth(r):
        return 50 + 5 * np.sin(r / 25)

    def packets(self, r):
        out, t = [], self.truth(r)
        for n in self.keys:
            evil = n in self.malicious and r >= self.attack_start
            val = t + self.rng.normal(0, self.noise_std)
            if evil:
                if self.attack == "false":
                    val = t + self.lie + self.rng.normal(0, self.noise_std)
                elif self.attack == "conflicting":
                    val = t + self.rng.uniform(-30, 30)
                elif self.attack == "silent":
                    continue
                elif self.attack == "replay":
                    if n in self.last_pkt:
                        out.append(self.last_pkt[n])   # resend old packet
                    continue
            pkt = build_packet(self.keys[n], n, r + 1, float(val), r * 100)
            if evil and self.attack == "tamper":
                b = bytearray(pkt)
                b[7] ^= 0x01                            # flip a payload bit
                pkt = bytes(b)
            else:
                self.last_pkt[n] = pkt
            out.append(pkt)
        if self.loss > 0:                # wireless packet loss
            out = [p for p in out if self.rng.random() >= self.loss]
        return out


class UDPSource:
    """Collects every 29-byte datagram that arrives within one round window."""

    def __init__(self, port, round_ms=500):
        self.round_ms = round_ms
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", port))

    def packets(self, r):
        out, end = [], time.time() + self.round_ms / 1000
        while True:
            left = end - time.time()
            if left <= 0:
                return out
            self.sock.settimeout(left)
            try:
                out.append(self.sock.recv(256))
            except socket.timeout:
                return out


class SerialSource:
    """UNTESTED WITH HARDWARE. Needs: pip install pyserial.
    The receiver node must output exactly 29 raw bytes per packet and nothing
    else (no text, no newlines). There is no resync: if bytes are lost the
    framing breaks until the port is reopened."""

    def __init__(self, port, baud=115200, round_ms=500):
        import serial  # imported here so sim/udp work without pyserial
        self.ser = serial.Serial(port, baud, timeout=0.05)
        self.round_ms = round_ms

    def packets(self, r):
        buf, end = b"", time.time() + self.round_ms / 1000
        while time.time() < end:
            buf += self.ser.read(PACKET_LEN)
        return [buf[i:i + PACKET_LEN] for i in range(0, len(buf), PACKET_LEN)]


# --------------------------------------------------------- ground station
class GroundStation:
    def __init__(self, keys, log_path):
        self.keys = keys
        self.rx = Receiver(keys)
        self.engine = TrustEngine(list(keys))
        self.counts = Counter()
        self.pk = {n: {"ok": 0, "first": None} for n in keys}   # per-node stats
        os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
        self.f = open(log_path, "w", newline="")
        self.w = csv.writer(self.f)
        self.w.writerow(LOG_HEADER)

    def process_round(self, r, packets):
        t0 = time.perf_counter()
        readings, rejected = {}, {}
        for p in packets:
            s, n, v, _ts = self.rx.verify(p)
            self.counts[s] += 1
            if s == "ok":
                readings[n] = v
                st = self.pk[n]
                st["ok"] += 1
                if st["first"] is None:
                    st["first"] = self.rx.last_counter[n]
            elif s in ("tamper", "replay"):
                rejected[n] = s
        status, consensus = self.engine.update(readings, set(rejected), r)
        latency = (time.perf_counter() - t0) * 1000
        for n in self.keys:
            label = rejected[n] if status[n] == "rejected" else status[n]
            self.w.writerow([
                r, n,
                "" if n not in readings else round(readings[n], 3),
                round(self.engine.trust[n], 3), label,
                "" if consensus is None else round(consensus, 3),
                round(latency, 3)])
        self.f.flush()                      # dashboard can read live
        return {"consensus": consensus, "readings": readings,
                "status": status, "latency_ms": latency}

    def summary(self):
        """Per-node packet statistics. The loss estimate compares packets
        received with the counter range (the counter goes up by 1 per packet)."""
        lines = ["", "Session summary (per node):"]
        for n in self.keys:
            st = self.pk[n]
            if st["ok"] == 0:
                lines.append(f"  node {n}: no valid packets")
                continue
            last = self.rx.last_counter[n]
            span = last - st["first"] + 1
            loss = max(0.0, 1 - st["ok"] / span) * 100
            lines.append(f"  node {n}: {st['ok']} valid packets, counters "
                         f"{st['first']}..{last}, estimated loss {loss:.1f}%")
        lines.append("  (loss estimate is only valid if no node restarted during the run)")
        rejected = {k: v for k, v in self.counts.items() if k != "ok"}
        lines.append(f"  rejected packets: {rejected or 'none'}")
        return "\n".join(lines)

    def close(self):
        self.f.close()


# ------------------------------------------------------------- simulation
def run_simulation(attack="false", n_nodes=4, malicious=None, rounds=200,
                   attack_start=50, seed=1, log_path=None, loss=0.0, lie=20.0):
    node_ids = list(range(1, n_nodes + 1))
    if malicious is None:                 # [] means "no attacker"
        malicious = [n_nodes]
    log_path = log_path or os.path.join(ROOT, "data", "receiver_log.csv")
    keys = demo_keys(node_ids)
    src = SimulatedSource(keys, malicious, attack, attack_start, seed=seed,
                          loss=loss, lie=lie)
    gs = GroundStation(keys, log_path)
    err_fw, err_auth, lat = [], [], []
    for r in range(rounds):
        res = gs.process_round(r, src.packets(r))
        lat.append(res["latency_ms"])
        if r >= attack_start and res["consensus"] is not None:
            t = src.truth(r)
            err_fw.append(abs(res["consensus"] - t))
            err_auth.append(abs(np.mean(list(res["readings"].values())) - t))
    gs.close()
    flags = gs.engine.first_flag
    return {
        "attack": attack, "n_nodes": n_nodes, "malicious": malicious,
        "err_framework": float(np.mean(err_fw)) if err_fw else float("nan"),
        "err_auth_only": float(np.mean(err_auth)) if err_auth else float("nan"),
        "latency_ms": float(np.mean(lat[1:])),   # skip first (warm-up) round
        "detect_delay": {m: flags[m] - attack_start
                         for m in malicious if m in flags},
        "false_flags": [n for n in flags if n not in malicious],
        "rejected": {k: v for k, v in gs.counts.items() if k != "ok"},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", choices=["sim", "udp", "serial"], default="sim")
    ap.add_argument("--attack", default="false",
                    choices=["false", "conflicting", "silent", "replay", "tamper"])
    ap.add_argument("--nodes", type=int, default=4)
    ap.add_argument("--rounds", type=int, default=200)
    ap.add_argument("--log", default=os.path.join(ROOT, "data", "receiver_log.csv"))
    ap.add_argument("--keys", help="keys.json (omit to use DEMO keys)")
    ap.add_argument("--port", type=int, default=5005)
    ap.add_argument("--serial-port", default="COM5")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--round-ms", type=int, default=500)
    a = ap.parse_args()

    if a.source == "sim":
        s = run_simulation(a.attack, a.nodes, None, a.rounds, log_path=a.log)
        print(f"Nodes {a.nodes}, malicious {s['malicious']}, attack: {s['attack']}")
        print(f"  Mean error, authentication only (plain average): {s['err_auth_only']:.3f}")
        print(f"  Mean error, full framework (trust + median)    : {s['err_framework']:.3f}")
        print(f"  Detection delay (rounds): {s['detect_delay'] or 'not flagged'}")
        print(f"  Honest nodes wrongly flagged: {s['false_flags'] or 'none'}")
        print(f"  Packets rejected: {s['rejected'] or 'none'}")
        print(f"  Log written to {a.log}")
        return

    node_ids = list(range(1, a.nodes + 1))
    if a.keys:
        keys = load_keys(a.keys)
    else:
        print("WARNING: using DEMO keys. Do not use for the real demo.")
        keys = demo_keys(node_ids)
    src = (UDPSource(a.port, a.round_ms) if a.source == "udp"
           else SerialSource(a.serial_port, a.baud, a.round_ms))
    gs = GroundStation(keys, a.log)
    print(f"Listening ({a.source}). Ctrl+C to stop. Log: {a.log}")
    r = 0
    try:
        while True:
            res = gs.process_round(r, src.packets(r))
            tr = {n: round(t, 2) for n, t in gs.engine.trust.items()}
            print(f"round {r}: consensus={res['consensus']} trust={tr} {res['status']}")
            r += 1
    except KeyboardInterrupt:
        pass
    finally:
        gs.close()
        print(gs.summary())


if __name__ == "__main__":
    main()