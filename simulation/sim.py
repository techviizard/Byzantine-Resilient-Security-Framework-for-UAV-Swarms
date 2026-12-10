"""
Byzantine-resilient UAV swarm: starter simulation (Step 1 of the project).

Compares two ways of combining UAV readings each round:
  1. Baseline  : plain average of all received values (no trust)
  2. Framework : trust scoring + trust-weighted median (our method)

Run:  python simulation/sim.py
Out:  data/sim_log.csv   (log format shared with the dashboard)
      results/sim_plot.png
"""
import csv
import os
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# ---------------- settings (change these) ----------------
N_NODES = 4          # try 3, 4, 7, 10
MALICIOUS = [3]      # indices of malicious nodes (must be fewer than N/2)
ATTACK = "false"
ROUNDS = 200
ATTACK_START = 50    # round at which the node turns malicious
NOISE_STD = 0.5      # honest sensor noise
DEV_LIMIT = 3.0      # deviation from median above this = suspicious
TRUST_DROP = 0.7     # trust multiplied by this on a bad round
TRUST_RISE = 0.02    # trust added on a good round
TRUST_MIN = 0.3      # below this: node is flagged malicious
SEED = 1
# ----------------------------------------------------------

rng = np.random.default_rng(SEED)


def true_signal(r):
    """The real thing the UAVs are observing (e.g. a target's range)."""
    return 50 + 5 * np.sin(r / 25)


def sensor_reading(node, r):
    truth = true_signal(r)
    honest = truth + rng.normal(0, NOISE_STD)
    if node in MALICIOUS and r >= ATTACK_START:
        if ATTACK == "false":
            return truth + 20 + rng.normal(0, NOISE_STD)   # consistent lie
        if ATTACK == "conflicting":
            return truth + rng.uniform(-30, 30)            # random garbage
        if ATTACK == "silent":
            return None                                    # sends nothing
    return honest


def weighted_median(values, weights):
    order = np.argsort(values)
    v = np.array(values)[order]
    w = np.array(weights)[order]
    cum = np.cumsum(w)
    return float(v[np.searchsorted(cum, cum[-1] / 2)])


def run():
    trust = np.ones(N_NODES)
    rows, truth_l, base_l, fw_l = [], [], [], []
    trust_hist = []
    detect_round = {}

    for r in range(ROUNDS):
        readings = {n: sensor_reading(n, r) for n in range(N_NODES)}
        received = {n: v for n, v in readings.items() if v is not None}
        vals = list(received.values())
        med = float(np.median(vals))

        status = {}
        for n in range(N_NODES):
            if n not in received:                    # silent node
                trust[n] = max(0.0, trust[n] * TRUST_DROP)
                status[n] = "silent"
            elif abs(received[n] - med) > DEV_LIMIT:  # far from the group
                trust[n] = max(0.0, trust[n] * TRUST_DROP)
                status[n] = "suspect"
            else:
                trust[n] = min(1.0, trust[n] + TRUST_RISE)
                status[n] = "ok"
            if trust[n] < TRUST_MIN:
                status[n] = "malicious"
                detect_round.setdefault(n, r)

        ids = list(received.keys())
        weights = [trust[n] if trust[n] >= TRUST_MIN else 0.0 for n in ids]
        if sum(weights) == 0:
            weights = [1.0] * len(ids)
        consensus = weighted_median(vals, weights)
        baseline = float(np.mean(vals))

        truth_l.append(true_signal(r))
        base_l.append(baseline)
        fw_l.append(consensus)
        trust_hist.append(trust.copy())

        for n in range(N_NODES):
            rows.append([r, n, "" if n not in received else round(received[n], 3),
                         round(trust[n], 3), status[n], round(consensus, 3), 0])

    return rows, np.array(truth_l), np.array(base_l), np.array(fw_l), \
        np.array(trust_hist), detect_round


def main():
    rows, truth, base, fw, trust_hist, detect = run()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    with open(os.path.join(root, "data", "sim_log.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["round", "node_id", "reported_value", "trust_score",
                    "status", "consensus_value", "latency_ms"])
        w.writerows(rows)

    a = slice(ATTACK_START, ROUNDS)
    err_base = np.mean(np.abs(base[a] - truth[a]))
    err_fw = np.mean(np.abs(fw[a] - truth[a]))
    false_pos = [n for n in detect if n not in MALICIOUS]

    print(f"Nodes: {N_NODES} | Malicious: {MALICIOUS} | Attack: {ATTACK}")
    print(f"Mean error after attack starts:")
    print(f"  Baseline (average)        : {err_base:.3f}")
    print(f"  Framework (trust+median)  : {err_fw:.3f}")
    for m in MALICIOUS:
        if m in detect:
            print(f"Node {m} flagged at round {detect[m]} "
                  f"(delay {detect[m] - ATTACK_START} rounds)")
        else:
            print(f"Node {m} NOT detected")
    print(f"Honest nodes wrongly flagged: {false_pos if false_pos else 'none'}")

    fig, ax = plt.subplots(2, 1, figsize=(9, 7), sharex=True)
    ax[0].plot(truth, "k--", label="True value")
    ax[0].plot(base, "r", alpha=0.8, label="Baseline (average)")
    ax[0].plot(fw, "g", label="Framework (trust + median)")
    ax[0].axvline(ATTACK_START, color="gray", ls=":")
    ax[0].set_ylabel("Swarm decision")
    ax[0].set_title(f"{N_NODES} UAVs, malicious {MALICIOUS}, attack: {ATTACK}")
    ax[0].legend()
    for n in range(N_NODES):
        ax[1].plot(trust_hist[:, n], label=f"UAV {n}" + (" (malicious)" if n in MALICIOUS else ""))
    ax[1].axhline(TRUST_MIN, color="gray", ls=":")
    ax[1].set_ylabel("Trust score")
    ax[1].set_xlabel("Round")
    ax[1].legend()
    plt.tight_layout()
    plt.savefig(os.path.join(root, "results", "sim_plot.png"), dpi=150)


if __name__ == "__main__":
    main()