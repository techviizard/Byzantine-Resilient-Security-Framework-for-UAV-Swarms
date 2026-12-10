"""
Run:  python tests/test_security.py
Checks: normal packet, replay, tamper (header/payload/tag), unknown node,
wrong length, forged-packet counter attack, wrong key.
Also writes docs/test_vectors.txt for the firmware (Nitya) to match.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ground_station"))
from secure_packet import build_packet, Receiver, PACKET_LEN  # noqa: E402

# DEMO KEYS ONLY. Real keys must never be committed to GitHub.
KEYS = {n: bytes([n] * 16) for n in (1, 2, 3)}


def flip(packet, index):
    b = bytearray(packet)
    b[index] ^= 0x01
    return bytes(b)


def run():
    results = []

    def check(name, got, expected):
        ok = got == expected
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: got '{got}', expected '{expected}'")

    rx = Receiver(KEYS)
    p1 = build_packet(KEYS[1], 1, 1, 50.25, 1000)
    check("packet length is 29 bytes", len(p1), PACKET_LEN)

    s, n, v, t = rx.verify(p1)
    check("valid packet accepted", s, "ok")
    check("value decrypted correctly", round(v, 2), 50.25)
    check("timestamp decrypted correctly", t, 1000)

    check("REPLAY of same packet rejected", rx.verify(p1)[0], "replay")

    p2 = build_packet(KEYS[1], 1, 2, 51.0, 2000)
    check("next counter accepted", rx.verify(p2)[0], "ok")

    old = build_packet(KEYS[1], 1, 1, 99.0, 3000)
    check("OLD counter with new data rejected", rx.verify(old)[0], "replay")

    p3 = build_packet(KEYS[1], 1, 3, 52.0, 3000)
    check("TAMPER payload bit rejected", rx.verify(flip(p3, 7))[0], "tamper")
    check("TAMPER tag bit rejected", rx.verify(flip(p3, 28))[0], "tamper")
    check("TAMPER counter in header rejected", rx.verify(flip(p3, 4))[0], "tamper")
    relabel = build_packet(KEYS[3], 3, 50, 50.0, 1)   # UAV 3's packet...
    check("RELABEL as another valid UAV (3 -> 2) rejected",
          rx.verify(flip(relabel, 0))[0], "tamper")     # ...claims to be UAV 2
    check("original p3 still accepted after forged ones",
          rx.verify(p3)[0], "ok")

    unknown = build_packet(bytes([9] * 16), 9, 1, 50.0, 1)
    check("UNKNOWN node rejected", rx.verify(unknown)[0], "unknown_node")

    check("wrong length rejected", rx.verify(p3[:-1])[0], "bad_length")

    wrong_key = build_packet(bytes([7] * 16), 2, 1, 50.0, 1)
    check("packet signed with wrong key rejected", rx.verify(wrong_key)[0], "tamper")

    forged_high = build_packet(bytes([7] * 16), 3, 4_000_000_000, 50.0, 1)
    rx.verify(forged_high)
    real = build_packet(KEYS[3], 3, 1, 50.0, 1)
    check("forged high counter does NOT block real node", rx.verify(real)[0], "ok")

    print(f"\n{sum(results)}/{len(results)} tests passed")

    # ---- test vectors for firmware ----
    vec = [
        "AES-GCM TEST VECTORS (for STM32/ESP32 firmware)",
        "Packet = NodeID(1) | Counter(4, big-endian) | Ciphertext(8) | Tag(16)",
        "Nonce  = NodeID(1) + 7 zero bytes + Counter(4, big-endian)  (12 bytes)",
        "AAD    = NodeID(1) | Counter(4)  (first 5 bytes of the packet)",
        "Payload (plaintext) = float32 value, big-endian | uint32 timestamp_ms, big-endian",
        "",
    ]
    for node, ctr, val, ts in [(1, 1, 50.25, 1000), (2, 7, 49.5, 123456), (3, 100, 52.75, 99999)]:
        pkt = build_packet(KEYS[node], node, ctr, val, ts)
        vec += [f"Node {node}, counter {ctr}, value {val}, timestamp_ms {ts}",
                f"  key    : {KEYS[node].hex()}",
                f"  packet : {pkt.hex()}", ""]
    with open(os.path.join(ROOT, "docs", "test_vectors.txt"), "w") as f:
        f.write("\n".join(vec))

    return all(results)


if __name__ == "__main__":
    sys.exit(0 if run() else 1)