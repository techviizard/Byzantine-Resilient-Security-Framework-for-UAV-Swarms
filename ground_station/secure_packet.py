"""
Secure packet layer (AES-GCM) for the UAV swarm project.

Packet (29 bytes, fixed size):
    Node ID   1 byte   | sent in clear, authenticated (AAD)
    Counter   4 bytes  | big-endian, sent in clear, authenticated (AAD)
    Payload   8 bytes  | ENCRYPTED: float32 value + uint32 timestamp_ms
    Auth tag 16 bytes  | AES-GCM tag

Nonce (12 bytes) = node_id (1) + 7 zero bytes + counter (4).
Each node has its own 16-byte pre-shared key, so (key, nonce) never repeats
as long as the counter only increases. NEVER reuse a counter with the same key.
"""
import struct
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PACKET_LEN = 1 + 4 + 8 + 16  # 29 bytes


def _nonce(node_id: int, counter: int) -> bytes:
    return bytes([node_id]) + b"\x00" * 7 + struct.pack(">I", counter)


def build_packet(key: bytes, node_id: int, counter: int,
                 value: float, timestamp_ms: int) -> bytes:
    """Used by the UAV side (and by the simulator / tests)."""
    header = bytes([node_id]) + struct.pack(">I", counter)
    payload = struct.pack(">fI", value, timestamp_ms & 0xFFFFFFFF)
    ct_and_tag = AESGCM(key).encrypt(_nonce(node_id, counter), payload, header)
    return header + ct_and_tag  # 5 + 8 + 16 = 29 bytes


class Receiver:
    """Ground-station side: verifies, rejects replays, decrypts."""

    def __init__(self, keys: dict):
        self.keys = keys                       # {node_id: 16-byte key}
        self.last_counter = {n: -1 for n in keys}

    def verify(self, packet: bytes):
        """Returns (status, node_id, value, timestamp_ms).
        status: ok | bad_length | unknown_node | tamper | replay
        """
        if len(packet) != PACKET_LEN:
            return "bad_length", None, None, None
        node_id = packet[0]
        if node_id not in self.keys:
            return "unknown_node", node_id, None, None
        counter = struct.unpack(">I", packet[1:5])[0]
        try:
            payload = AESGCM(self.keys[node_id]).decrypt(
                _nonce(node_id, counter), packet[5:], packet[:5])
        except InvalidTag:
            return "tamper", node_id, None, None
        # Check the counter only AFTER the tag is valid, so a forged packet
        # cannot push the counter forward and block the real node.
        if counter <= self.last_counter[node_id]:
            return "replay", node_id, None, None
        self.last_counter[node_id] = counter
        value, ts = struct.unpack(">fI", payload)
        return "ok", node_id, value, ts