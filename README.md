# Byzantine-Resilient Security Framework for UAV Swarms

> Collaborative border-surveillance and Counter-UAS (C-UAS) scenario  
> Final Year Project 2026-27 | Dept. of Electronics & Telecommunication Engineering  
> Sinhgad Technical Education Society's NBN Sinhgad Technical Institutes Campus, Ambegaon (Bk), Pune-41

**Guide:** Prof. Gouri P. Brahmankar

| Member | Roll No. | Responsibility |
|---|---|---|
| Vidhi Inchure | 72337616G | Software, security, simulation, ground-station code |
| Nitya Kalyani | 72337414H | Hardware, firmware, wireless link |
| Diksha Kshirsagar | 72337446F | Report, documentation, dashboard, PPT |

---

## Overview

In a decentralised UAV swarm, one compromised UAV can send false or conflicting data and influence the collective decision. This project builds a laboratory-scale framework that combines:

- UAV authentication
- Encrypted UAV-to-ground communication (AES-GCM)
- Trust / reputation scoring
- Malicious-node detection
- Byzantine-resilient (trust-weighted median) consensus

A ground station is used for monitoring, logging and visualisation.

## System Architecture

```mermaid
flowchart TD
    U1[UAV 1<br/>ESP32/STM32] -->|Encrypted packet| GS
    U2[UAV 2<br/>ESP32/STM32] -->|Encrypted packet| GS
    U3[UAV 3<br/>ESP32/STM32<br/>can turn malicious] -->|Encrypted packet| GS
    GS[Ground Station - PC<br/>Verify, Trust, Consensus, Log] --> D[Dashboard<br/>Status, Trust, Alerts]
```

## Fixed Design Decisions

- 3 UAV nodes (ESP32/STM32) plus 1 ground station (PC)
- Tolerates 1 faulty/malicious UAV through trust-weighted median voting
- AES-GCM with pre-shared keys and a per-message counter (replay protection)
- Fixed-size packet (see below)
- Baseline for comparison: plain averaging with no trust
- The simulation also runs 4, 7 and 10 nodes to show the n ≥ 3f+1 Byzantine bound

> **Note:** With 3 UAVs, median voting tolerates 1 faulty node. Full Byzantine agreement (n ≥ 3f+1) needs 4 voters, which is shown in simulation.

## Packet Format

| Field | Size | Purpose |
|---|---|---|
| Node ID | 1 byte | Identifies the UAV |
| Counter | 4 bytes | Prevents replay |
| Payload | 8 bytes | Sensor value and timestamp (encrypted) |
| Auth tag | 16 bytes | AES-GCM tag (header authenticated, payload encrypted) |

## Log Format

One row per node per round, CSV:

```
round, node_id, reported_value, trust_score, status, consensus_value, latency_ms
```

`status` is one of: `ok`, `suspect`, `malicious`, `silent`, `replay`, `tamper`

## Workflow (each round)

| Step | Action | Owner |
|---|---|---|
| 1 | Read sensor value (real or simulated) | Nitya |
| 2 | Build packet: ID + counter + payload | Nitya |
| 3 | Encrypt with AES-GCM, attach auth tag | Nitya |
| 4 | Send over wireless link | Nitya |
| 5 | Check Node ID is known | Vidhi |
| 6 | Verify auth tag (fail: drop, log `tamper`) | Vidhi |
| 7 | Check counter is new (fail: drop, log `replay`) | Vidhi |
| 8 | Decrypt payload | Vidhi |
| 9 | Wait for round window (missing node = `silent`) | Vidhi |
| 10 | Compute median of received values | Vidhi |
| 11 | Compute each node's deviation from the median | Vidhi |
| 12 | Update trust: large deviation lowers trust, normal behaviour recovers it slowly | Vidhi |
| 13 | Trust below threshold: mark `suspect`/`malicious`, reduce or remove weight | Vidhi |
| 14 | Consensus = trust-weighted median | Vidhi |
| 15 | Write log row | Vidhi |
| 16 | Show node status, trust scores, consensus value | Diksha |
| 17 | Raise alert if malicious node detected | Diksha |

## Attack Cases Demonstrated

| Attack | Node behaviour | Expected result |
|---|---|---|
| False data | Sends a wrong value | Trust drops, node flagged, consensus unaffected |
| Conflicting data | Sends different values at different times | Same as above |
| Replay | Resends an old packet | Rejected by counter check |
| Tampering | Modified packet | Rejected by auth tag |
| Silent node | Stops sending | Marked `silent`, consensus uses the other two |

## Evaluation Metrics

- Malicious-node detection rate
- False-positive rate
- Consensus error (proposed framework vs. plain-averaging baseline)
- Consensus latency
- Communication and computation overhead

## Repository Structure

```
.
├── README.md
├── docs/               # report chapters, PPT, references, diagrams
├── simulation/         # Python simulation: nodes, attacks, trust, consensus, plots
├── ground_station/     # receiver, crypto verification, trust and consensus, logger
├── firmware/           # ESP32/STM32 node code
├── dashboard/          # dashboard reading the log file
├── data/               # sample and dummy logs
└── results/            # plots and metrics tables
```

## Getting Started

```bash
# clone
git clone <repo-url>
cd <repo-name>

# simulation and ground station
pip install -r requirements.txt
python simulation/run_experiments.py

# ground station (live mode)
python ground_station/receiver.py

# dashboard
python dashboard/app.py
```

> Update the commands above as the code is added.

## Timeline

| Date | Vidhi | Nitya | Diksha |
|---|---|---|---|
| 9 Dec | Packet, crypto and log spec; repo setup | Pick board and radio; parts list | Report outline; dummy log |
| 10 Dec | Simulation skeleton | Radio link started | Chapters 1-2 |
| 11 Dec | Trust, consensus, baseline | Radio link working | Dashboard on dummy data |
| 12 Dec | Crypto and experiments | Firmware packets; malicious mode | Chapter 3 |
| 13 Dec | Ground-station receiver | Real packets to ground station | Chapter 4; dashboard finished |
| 14 Dec | End-to-end test with malicious node | Support test, fix bugs | Connect dashboard to live log |
| 15 Dec | Metrics and results text | Hardware write-up | PPT and report merge |
| 16 Dec | Demo rehearsal | Demo rehearsal | Final review |

## Team Rules

- Push to the shared repo every evening.
- Report blockers to the group the same day.
- Use feature branches and open a pull request into `main`.
- On 15 Dec, everyone reads the others' sections so each member can explain the whole project.

## References

1. P. Onukak et al., "Reputation-Enhanced Practical Byzantine Fault Tolerance Algorithm for Node Capture Attacks on UAV Networks," *Discover Internet of Things*, vol. 5, Art. 63, 2025.
2. L. He et al., "A Post-Quantum Authentication and Key Agreement Scheme for Drone Swarms," *Electronics*, vol. 14, no. 17, 3364, 2025.
3. R. Ren et al., "Securing Cooperative Sensing in UAV Swarms Against Conformity-Driven Byzantine Attacks," arXiv:2608.28017, 2026.
4. Jithu Vijay V.P., Shahanas I.N., Sabu M. Thampi, Aiswarya S. Nair, "A quantum-secure digital signature-based communication protocol for the Internet of Drones (IoD)." *(venue and year to be added)*

## Limitations and Future Work

- Laboratory-scale prototype; it cannot fully reproduce real border or C-UAS conditions.
- Pre-shared keys are used for the demo; key distribution and post-quantum schemes (refs 2 and 4) are future work.
- A node with a temporary sensor or link problem may be wrongly flagged; trust recovery is designed to reduce this.
- Consensus and communication overhead grow with the number of UAVs.

## License

Add a license (e.g. MIT) or mark as academic use only.
