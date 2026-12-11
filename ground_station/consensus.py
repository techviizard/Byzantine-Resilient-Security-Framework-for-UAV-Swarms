"""
Trust scoring + trust-weighted median consensus (ground-station side).

Per round:
  1. Take the values that passed authentication (valid packets only).
  2. Median of those values.
  3. A node far from the median loses trust; a node near it regains trust slowly.
  4. Nodes below MIN_TRUST are ignored (weight 0).
  5. Consensus = weighted median of the remaining values.

Design notes (explain these at the review):
  * A node needs >= MIN_VOTERS readings in the round before anyone is judged.
    With only 2 readings you cannot tell which one is lying.
  * Packets rejected for tamper/replay do NOT reduce the sender's trust:
    an attacker could forge such packets in an honest node's name and
    destroy its reputation. They are logged, not punished.
  * A missing packet is not punished at once (wireless links drop packets).
    Trust only falls after SILENT_GRACE consecutive missed rounds. Without
    this, 5% packet loss wrongly flagged honest UAVs in 30% of our runs.
"""
import numpy as np

MIN_VOTERS = 3
SILENT_GRACE = 3      # consecutive missed rounds tolerated


def weighted_median(values, weights):
    order = np.argsort(values)
    v = np.asarray(values, float)[order]
    w = np.asarray(weights, float)[order]
    cum = np.cumsum(w)
    return float(v[np.searchsorted(cum, cum[-1] / 2)])


class TrustEngine:
    def __init__(self, node_ids, dev_limit=3.0, drop=0.7, rise=0.02,
                 min_trust=0.3, silent_grace=SILENT_GRACE):
        self.silent_grace = silent_grace
        self.missed = {n: 0 for n in node_ids}
        self.dev_limit = dev_limit
        self.drop = drop
        self.rise = rise
        self.min_trust = min_trust
        self.trust = {n: 1.0 for n in node_ids}
        self.first_flag = {}          # node -> round when first flagged

    def update(self, readings, rejected_ids, rnd):
        """readings: {node: value} of VALID packets this round.
        rejected_ids: nodes whose packets failed tamper/replay checks.
        Returns (status_per_node, consensus_or_None)."""
        status = {}
        vals = list(readings.values())
        can_judge = len(vals) >= MIN_VOTERS
        med = float(np.median(vals)) if vals else None

        for n in self.trust:
            if n in readings:
                self.missed[n] = 0
                if can_judge and abs(readings[n] - med) > self.dev_limit:
                    self.trust[n] *= self.drop
                    status[n] = "suspect"
                elif can_judge:
                    self.trust[n] = min(1.0, self.trust[n] + self.rise)
                    status[n] = "ok"
                else:
                    status[n] = "ok"
            elif n in rejected_ids:
                status[n] = "rejected"          # tamper / replay: no penalty
            else:                               # nothing arrived: silent
                self.missed[n] += 1
                if self.missed[n] > self.silent_grace:
                    self.trust[n] *= self.drop
                status[n] = "silent"

            if self.trust[n] < self.min_trust:
                self.first_flag.setdefault(n, rnd)
                if status[n] in ("ok", "suspect"):
                    status[n] = "malicious"

        if not readings:
            return status, None
        ids = list(readings)
        w = [self.trust[n] if self.trust[n] >= self.min_trust else 0.0
             for n in ids]
        if sum(w) == 0:
            w = [1.0] * len(ids)
        return status, weighted_median([readings[n] for n in ids], w)