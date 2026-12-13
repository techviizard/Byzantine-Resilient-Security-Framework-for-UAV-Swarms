"""
Turns a receiver log into the numbers for the report.

Usage:
  python ground_station/analyze_log.py data/hw_test1.csv
  python ground_station/analyze_log.py data/hw_test1.csv --truth 50 --round-ms 1000
  python ground_station/analyze_log.py data/hw_test1.csv --from-round 5 --to-round 60

--truth       the real value the nodes measure (50 for the simulated sensor,
              or the real distance in cm once a sensor is used)
--round-ms    the --round-ms you used when running the receiver
--from-round / --to-round   analyse only part of the run

A text copy is saved next to the log as <log>_summary.txt
"""
import argparse
import csv
import os
import statistics
from collections import Counter, defaultdict

ap = argparse.ArgumentParser()
ap.add_argument("log")
ap.add_argument("--truth", type=float, default=50.0)
ap.add_argument("--round-ms", type=float, default=1000.0)
ap.add_argument("--min-nodes", type=int, default=None,
                help="only judge accuracy on rounds where at least this many "
                     "nodes reported (default: all nodes)")
ap.add_argument("--from-round", type=int, default=0)
ap.add_argument("--to-round", type=int, default=10**9)
a = ap.parse_args()

rounds = defaultdict(list)
with open(a.log, newline="") as f:
    for r in csv.DictReader(f):
        rnd = int(r["round"])
        if a.from_round <= rnd <= a.to_round:
            rounds[rnd].append(r)
if not rounds:
    raise SystemExit("No rows found in that range.")

nodes = sorted({int(r["node_id"]) for rs in rounds.values() for r in rs})
out = []


def p(line=""):
    print(line)
    out.append(line)


p(f"Log: {os.path.basename(a.log)}  |  rounds {min(rounds)}..{max(rounds)} "
  f"({len(rounds)} rounds, {len(nodes)} nodes, {a.round_ms:.0f} ms per round)")

# ---------------------------------------------------------- status counts
p("\n1. Status of each node (number of rounds)")
p(f"   {'node':<6}{'ok':>6}{'suspect':>9}{'malicious':>11}{'silent':>8}"
  f"{'replay':>8}{'tamper':>8}   silent %")
first_suspect, first_mal = {}, {}
for n in nodes:
    c = Counter()
    for rnd in sorted(rounds):
        for r in rounds[rnd]:
            if int(r["node_id"]) == n:
                c[r["status"]] += 1
                if r["status"] in ("suspect", "malicious"):
                    first_suspect.setdefault(n, rnd)
                if r["status"] == "malicious":
                    first_mal.setdefault(n, rnd)
    tot = sum(c.values())
    p(f"   {n:<6}{c['ok']:>6}{c['suspect']:>9}{c['malicious']:>11}{c['silent']:>8}"
      f"{c['replay']:>8}{c['tamper']:>8}   {100 * c['silent'] / tot:.1f}%")

# -------------------------------------------------------------- detection
p("\n2. Detection time")
found = False
for n in nodes:
    if n in first_mal and n in first_suspect:
        found = True
        d = first_mal[n] - first_suspect[n]
        p(f"   node {n}: first suspect at round {first_suspect[n]}, flagged "
          f"malicious at round {first_mal[n]}  ->  {d} rounds "
          f"= about {d * a.round_ms / 1000:.1f} s")
if not found:
    p("   no node was flagged in this range")

# ------------------------------------------------- consensus vs plain average
bad = [rnd for rnd in rounds
       if any(r["status"] in ("suspect", "malicious") for r in rounds[rnd])]
good = [rnd for rnd in rounds if rnd not in bad]


MIN_NODES = a.min_nodes or len(nodes)


def errors(rs):
    fw, avg = [], []
    for rnd in rs:
        rows = rounds[rnd]
        vals = [float(r["reported_value"]) for r in rows if r["reported_value"] != ""]
        cons = rows[0]["consensus_value"]
        if len(vals) >= MIN_NODES and cons != "":
            fw.append(abs(float(cons) - a.truth))
            avg.append(abs(sum(vals) / len(vals) - a.truth))
    return fw, avg


p(f"\n3. Decision accuracy (true value = {a.truth})")
for name, rs in (("normal rounds (no node suspect)", good),
                 ("attack rounds (a node suspect or malicious)", bad)):
    fw, avg = errors(rs)
    if fw:
        skipped = len(rs) - len(fw)
        p(f"   {name}: {len(fw)} rounds"
          + (f" ({skipped} skipped: fewer than {MIN_NODES} nodes reported)" if skipped else ""))
        p(f"      mean error, plain average of all nodes : {statistics.mean(avg):.2f}")
        p(f"      mean error, framework consensus        : {statistics.mean(fw):.2f}")
    else:
        p(f"   {name}: no rounds")

# ----------------------------------------------------------------- timing
lat = [float(rounds[rnd][0]["latency_ms"]) for rnd in rounds][1:]
if lat:
    p(f"\n4. Ground-station processing time per round: mean {statistics.mean(lat):.2f} ms, "
      f"max {max(lat):.2f} ms")
p("\nNote: the 'silent %' column includes any time you unplugged or reset a board.")
p("For a clean packet-loss figure use a separate run with no resets and read the")
p("'estimated loss' line the receiver prints when you press Ctrl+C.")

with open(os.path.splitext(a.log)[0] + "_summary.txt", "w") as f:
    f.write("\n".join(out) + "\n")