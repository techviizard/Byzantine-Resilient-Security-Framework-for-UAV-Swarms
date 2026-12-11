"""
Experiments for the report (results chapter).

  A. Scalability   : 3, 4, 7, 10 UAVs, 1 liar          (false + conflicting data)
  B. Breaking point: how many liars can the swarm survive?
  C. Packet loss   : do honest UAVs get wrongly flagged on a lossy link?
  D. Overhead      : packet size, time to verify one packet

Run:  python simulation/experiments.py          (about 1-2 minutes)
Out:  results/exp_scalability.png, exp_breakdown.png, exp_loss.png,
      results/experiments.csv, results/results_table.md
All results are mean over SEEDS random runs. Liars all report the SAME lie
(coordinated), which is the hardest case for a median-based method.
"""
import csv
import os
import sys
import time

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ground_station"))
from receiver import run_simulation, demo_keys  # noqa: E402
from secure_packet import build_packet, Receiver  # noqa: E402

SEEDS = 20
ROUNDS = 200
OUT = os.path.join(ROOT, "results")
os.makedirs(OUT, exist_ok=True)
rows = []   # everything is also saved to experiments.csv


def sim(attack, n, f, seed, loss=0.0, lie=20.0):
    mal = list(range(n - f + 1, n + 1))          # last f nodes are liars
    return run_simulation(attack, n, mal, ROUNDS, seed=seed,
                          log_path=os.devnull, loss=loss, lie=lie)


def avg(runs, key):
    return float(np.nanmean([r[key] for r in runs]))


def detection_rate(runs):
    """Fraction of liars that were flagged (over all runs)."""
    tot = sum(len(r["malicious"]) for r in runs)
    hit = sum(len(r["detect_delay"]) for r in runs)
    return hit / tot if tot else float("nan")


def mean_delay(runs):
    d = [v for r in runs for v in r["detect_delay"].values()]
    return float(np.mean(d)) if d else float("nan")


def false_pos_rate(runs):
    """Fraction of runs in which at least one honest UAV was flagged."""
    return float(np.mean([1 if r["false_flags"] else 0 for r in runs]))


# ------------------------------------------------------------------ A
print("A. Scalability ...")
NS = [3, 4, 7, 10]
A = {}
for attack in ("false", "conflicting"):
    for n in NS:
        runs = [sim(attack, n, 1, s) for s in range(SEEDS)]
        A[(attack, n)] = dict(
            err_fw=avg(runs, "err_framework"), err_auth=avg(runs, "err_auth_only"),
            det=detection_rate(runs), delay=mean_delay(runs),
            fp=false_pos_rate(runs), lat=avg(runs, "latency_ms"))
        rows.append(["A_scalability", attack, n, 1, 0.0, *A[(attack, n)].values()])
        print(f"   {attack:11s} n={n:2d}  err {A[(attack, n)]['err_fw']:.2f} "
              f"vs {A[(attack, n)]['err_auth']:.2f}  det {A[(attack, n)]['det']:.0%}  "
              f"FP {A[(attack, n)]['fp']:.0%}  lat {A[(attack, n)]['lat']:.2f} ms")

fig, ax = plt.subplots(1, 3, figsize=(14, 4))
x = np.arange(len(NS))
for i, attack in enumerate(("false", "conflicting")):
    ax[0].bar(x + i * 0.4 - 0.4, [A[(attack, n)]["err_auth"] for n in NS], 0.2,
              label=f"Auth only ({attack})", alpha=0.6)
    ax[0].bar(x + i * 0.4 - 0.2, [A[(attack, n)]["err_fw"] for n in NS], 0.2,
              label=f"Framework ({attack})")
ax[0].set_xticks(x - 0.1); ax[0].set_xticklabels(NS)
ax[0].set_xlabel("Number of UAVs"); ax[0].set_ylabel("Mean consensus error")
ax[0].set_title("Error with 1 malicious UAV"); ax[0].legend(fontsize=7)
ax[1].plot(NS, [A[("false", n)]["delay"] for n in NS], "o-", label="false data")
ax[1].plot(NS, [A[("conflicting", n)]["delay"] for n in NS], "s-", label="conflicting")
ax[1].set_xlabel("Number of UAVs"); ax[1].set_ylabel("Rounds until flagged")
ax[1].set_title("Detection delay"); ax[1].legend()
ax[2].plot(NS, [A[("false", n)]["lat"] for n in NS], "o-", color="purple")
ax[2].set_xlabel("Number of UAVs"); ax[2].set_ylabel("ms per round")
ax[2].set_title("Ground-station processing time")
plt.tight_layout(); plt.savefig(os.path.join(OUT, "exp_scalability.png"), dpi=150)
plt.close()

# ------------------------------------------------------------------ B
print("B. Breaking point ...")
B = {}
fig, ax = plt.subplots(figsize=(7, 4.5))
for n in (4, 7, 10):
    fs = list(range(0, n))
    fw, au = [], []
    for f in fs:
        runs = [sim("false", n, f, s, lie=20.0 if s % 2 == 0 else -20.0)
                for s in range(20)]   # lie direction alternates
        fw.append(avg(runs, "err_framework")); au.append(avg(runs, "err_auth_only"))
        rows.append(["B_breakdown", "false", n, f, 0.0, avg(runs, "err_framework"),
                     avg(runs, "err_auth_only"), detection_rate(runs),
                     mean_delay(runs), false_pos_rate(runs), avg(runs, "latency_ms")])
    B[n] = (fs, fw, au)
    ax.plot([f / n for f in fs], fw, "o-", label=f"Framework, n={n}")
    ax.plot([f / n for f in fs], au, "x:", alpha=0.5, label=f"Auth only, n={n}")
    print(f"   n={n}: framework error by f = {[round(v, 1) for v in fw]}")
ax.axvline(0.5, color="gray", ls="--"); ax.text(0.51, ax.get_ylim()[1] * 0.9, "50%", color="gray")
ax.set_ylim(bottom=0)
ax.set_xlabel("Fraction of malicious UAVs (f / n)"); ax.set_ylabel("Mean consensus error")
ax.set_title("Breaking point (coordinated false data)"); ax.legend(fontsize=7)
plt.tight_layout(); plt.savefig(os.path.join(OUT, "exp_breakdown.png"), dpi=150)
plt.close()

# ------------------------------------------------------------------ C
print("C. Packet loss ...")
LOSS = [0.0, 0.05, 0.10, 0.20, 0.30]
C = {"clean": [], "attacked": []}
for loss in LOSS:
    runs0 = [sim("false", 4, 0, s, loss) for s in range(SEEDS)]
    runs1 = [sim("false", 4, 1, s, loss) for s in range(SEEDS)]
    C["clean"].append((false_pos_rate(runs0), avg(runs0, "err_framework")))
    C["attacked"].append((false_pos_rate(runs1), detection_rate(runs1),
                          avg(runs1, "err_framework")))
    for tag, rr in (("clean", runs0), ("attacked", runs1)):
        rows.append(["C_loss_" + tag, "false", 4, 0 if tag == "clean" else 1, loss,
                     avg(rr, "err_framework"), avg(rr, "err_auth_only"),
                     detection_rate(rr), mean_delay(rr), false_pos_rate(rr),
                     avg(rr, "latency_ms")])
    print(f"   loss {loss:.0%}: honest wrongly flagged (no attacker) "
          f"{C['clean'][-1][0]:.0%} | with attacker: FP {C['attacked'][-1][0]:.0%}, "
          f"detect {C['attacked'][-1][1]:.0%}, err {C['attacked'][-1][2]:.2f}")

fig, ax = plt.subplots(1, 2, figsize=(10, 4))
ax[0].plot([l * 100 for l in LOSS], [c[0] * 100 for c in C["clean"]], "o-", label="No attacker")
ax[0].plot([l * 100 for l in LOSS], [c[0] * 100 for c in C["attacked"]], "s-", label="With 1 attacker")
ax[0].set_xlabel("Packet loss (%)"); ax[0].set_ylabel("Runs with a wrongly flagged honest UAV (%)")
ax[0].set_title("False-detection rate"); ax[0].legend()
ax[1].plot([l * 100 for l in LOSS], [c[2] for c in C["attacked"]], "o-", color="green")
ax[1].set_xlabel("Packet loss (%)"); ax[1].set_ylabel("Mean consensus error")
ax[1].set_title("Accuracy under loss (1 attacker, 4 UAVs)")
plt.tight_layout(); plt.savefig(os.path.join(OUT, "exp_loss.png"), dpi=150)
plt.close()

# ------------------------------------------------------------------ D
print("D. Overhead ...")
key = bytes([1] * 16)
pkts = [build_packet(key, 1, i + 1, 50.0, i) for i in range(5000)]
rx = Receiver({1: key})
t0 = time.perf_counter()
for p in pkts:
    rx.verify(p)
verify_us = (time.perf_counter() - t0) / len(pkts) * 1e6
t0 = time.perf_counter()
for i in range(5000):
    build_packet(key, 1, 10_000 + i, 50.0, i)
build_us = (time.perf_counter() - t0) / 5000 * 1e6
plain = 1 + 4 + 8
print(f"   packet {29} B vs {plain} B plain (+{29 - plain} B, +{(29 - plain) / plain:.0%}); "
      f"verify {verify_us:.1f} us, build {build_us:.1f} us (on this PC)")

# ---------------------------------------------------------------- save
with open(os.path.join(OUT, "experiments.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["experiment", "attack", "n_nodes", "n_malicious", "packet_loss",
                "err_framework", "err_auth_only", "detection_rate",
                "detection_delay_rounds", "false_positive_rate", "latency_ms"])
    w.writerows([r[:5] + [round(v, 4) for v in r[5:]] for r in rows])

md = ["# Experiment results", "",
      f"Mean of {SEEDS} runs, {ROUNDS} rounds each, attack starts at round 50. "
      "Liars all send the same lie (coordinated).", "",
      "## A. Scalability (1 malicious UAV)", "",
      "| Attack | UAVs | Error: auth only | Error: framework | Detection rate | "
      "Delay (rounds) | Honest wrongly flagged | ms / round |",
      "|---|---|---|---|---|---|---|---|"]
for attack in ("false", "conflicting"):
    for n in NS:
        a = A[(attack, n)]
        md.append(f"| {attack} | {n} | {a['err_auth']:.2f} | {a['err_fw']:.2f} | "
                  f"{a['det']:.0%} | {a['delay']:.1f} | {a['fp']:.0%} | {a['lat']:.2f} |")
md += ["", "## B. Breaking point (coordinated false data, lie direction alternates +/-)", "",
       "The framework is reliable while malicious UAVs are a minority (f < n/2). At exactly "
       "f = n/2 honest and malicious UAVs are the same size, nobody can tell who is right, "
       "and the error is about half the lie size on average.", "",
       "| UAVs | Malicious | Error: framework | Error: auth only |", "|---|---|---|---|"]
for n in (4, 7, 10):
    fs, fw, au = B[n]
    for f, e1, e2 in zip(fs, fw, au):
        md.append(f"| {n} | {f} | {e1:.2f} | {e2:.2f} |")
md += ["", "## C. Packet loss (4 UAVs)", "",
       "| Loss | Honest wrongly flagged (no attacker) | Honest wrongly flagged (1 attacker) "
       "| Attacker detected | Error (1 attacker) |", "|---|---|---|---|---|"]
for l, c0, c1 in zip(LOSS, C["clean"], C["attacked"]):
    md.append(f"| {l:.0%} | {c0[0]:.0%} | {c1[0]:.0%} | {c1[1]:.0%} | {c1[2]:.2f} |")
md += ["", "## D. Overhead", "",
       f"- Packet: 29 bytes vs {plain} bytes unencrypted (+16-byte tag, +{(29 - plain) / plain:.0%})",
       f"- Time to verify and decrypt one packet: {verify_us:.1f} microseconds (on the PC used for these runs)",
       f"- Time to build and encrypt one packet: {build_us:.1f} microseconds (PC; the STM32/ESP32 will be slower)",
       f"- Data per round: 29 x n bytes (n = 4: {29 * 4} bytes)"]
open(os.path.join(OUT, "results_table.md"), "w").write("\n".join(md))
print("Saved plots, experiments.csv and results_table.md in results/")