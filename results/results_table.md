# Experiment results

Mean of 20 runs, 200 rounds each, attack starts at round 50. Liars all send the same lie (coordinated).

## A. Scalability (1 malicious UAV)

| Attack | UAVs | Error: auth only | Error: framework | Detection rate | Delay (rounds) | Honest wrongly flagged | ms / round |
|---|---|---|---|---|---|---|---|
| false | 3 | 6.66 | 0.39 | 100% | 3.0 | 0% | 0.15 |
| false | 4 | 4.99 | 0.26 | 100% | 3.0 | 0% | 0.09 |
| false | 7 | 2.86 | 0.22 | 100% | 3.0 | 0% | 0.13 |
| false | 10 | 2.00 | 0.16 | 100% | 3.0 | 0% | 0.15 |
| conflicting | 3 | 4.97 | 0.40 | 100% | 3.6 | 0% | 0.09 |
| conflicting | 4 | 3.77 | 0.26 | 100% | 3.4 | 0% | 0.09 |
| conflicting | 7 | 2.17 | 0.21 | 100% | 3.5 | 0% | 0.11 |
| conflicting | 10 | 1.49 | 0.17 | 100% | 3.5 | 0% | 0.13 |

## B. Breaking point (coordinated false data, lie direction alternates +/-)

The framework is reliable while malicious UAVs are a minority (f < n/2). At exactly f = n/2 honest and malicious UAVs are the same size, nobody can tell who is right, and the error is about half the lie size on average.

| UAVs | Malicious | Error: framework | Error: auth only |
|---|---|---|---|
| 4 | 0 | 0.27 | 0.20 |
| 4 | 1 | 0.26 | 5.00 |
| 4 | 2 | 10.06 | 9.99 |
| 4 | 3 | 20.00 | 15.00 |
| 7 | 0 | 0.18 | 0.15 |
| 7 | 1 | 0.21 | 2.85 |
| 7 | 2 | 0.21 | 5.71 |
| 7 | 3 | 0.26 | 8.57 |
| 7 | 4 | 19.99 | 11.42 |
| 7 | 5 | 20.00 | 14.28 |
| 7 | 6 | 19.99 | 17.13 |
| 10 | 0 | 0.16 | 0.13 |
| 10 | 1 | 0.16 | 1.99 |
| 10 | 2 | 0.18 | 3.99 |
| 10 | 3 | 0.19 | 6.00 |
| 10 | 4 | 0.22 | 8.00 |
| 10 | 5 | 10.00 | 9.99 |
| 10 | 6 | 19.99 | 12.00 |
| 10 | 7 | 19.99 | 13.99 |
| 10 | 8 | 20.00 | 16.00 |
| 10 | 9 | 19.99 | 18.00 |

## C. Packet loss (4 UAVs)

| Loss | Honest wrongly flagged (no attacker) | Honest wrongly flagged (1 attacker) | Attacker detected | Error (1 attacker) |
|---|---|---|---|---|
| 0% | 0% | 0% | 100% | 0.26 |
| 5% | 0% | 0% | 100% | 0.29 |
| 10% | 0% | 0% | 100% | 0.32 |
| 20% | 5% | 5% | 100% | 0.45 |
| 30% | 15% | 10% | 100% | 0.71 |

## D. Overhead

- Packet: 29 bytes vs 13 bytes unencrypted (+16-byte tag, +123%)
- Time to verify and decrypt one packet: 9.0 microseconds (on the PC used for these runs)
- Time to build and encrypt one packet: 9.3 microseconds (PC; the STM32/ESP32 will be slower)
- Data per round: 29 x n bytes (n = 4: 116 bytes)