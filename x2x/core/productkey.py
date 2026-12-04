"""Product key <-> DigitalProductId (Windows 8+ encoding with the 'N' marker)."""
from __future__ import annotations

from typing import Optional

CHARS = "BCDFGHJKMPQRTVWXY2346789"
KEY_OFFSET = 52

# Public Microsoft generic install keys / KMS client setup keys (Learn: "KMS client
# activation and product keys"). A machine showing one of these is activated by
# digital licence or KMS, not by its own key: nothing to reinstall.
GENERIC_KEYS = {
    "YTMG3-N6DKC-DKB77-7M9GH-8HVX7", "TX9XD-98N7V-6WMQ6-BX7FG-H8Q99",      # Home
    "VK7JG-NPHTM-C97JM-9MPGT-3V66T", "W269N-WFGWX-YVC9B-4J6C9-T83GX",      # Pro
    "XGVPP-NMH47-7TTHJ-W3FW7-8HV2C", "NPPR9-FWDCX-D2C8J-H872K-2YT43",      # Enterprise
    "YNMGQ-8RYV3-4PGQ3-C8XTP-7CFBY", "NW6C2-QMPVW-D7KKK-3GKT6-VCFB2",      # Education
    "M7XTQ-FN8P6-TTKYV-9D4CC-J462D", "DCPHK-NFMTC-H88MJ-PFHPY-QJ4BJ",      # LTSC 2019/2021, LTSB 2016
}


def decode_product_key(dpid: bytes) -> Optional[str]:
    if len(dpid) < KEY_OFFSET + 15:
        return None
    key = list(dpid[KEY_OFFSET:KEY_OFFSET + 15])
    win8 = (key[14] >> 3) & 1
    key[14] &= 0xF7
    if not any(key):
        return None
    out = ""
    last = 0
    for _ in range(25):
        cur = 0
        for j in range(14, -1, -1):
            cur = cur * 256 + key[j]
            key[j] = cur // 24
            cur %= 24
        out = CHARS[cur] + out
        last = cur
    if win8:
        rest = out[1:]
        out = ("N" + rest) if last == 0 else rest[:last] + "N" + rest[last:]
    return "-".join(out[i:i + 5] for i in range(0, 25, 5))


def encode_product_key(key: str) -> bytes:
    """Inverse of decode (Win8+ form). Returns a 15-byte block placed at offset 52 of a dummy DigitalProductId."""
    k = key.replace("-", "").upper()
    if len(k) != 25 or k.count("N") != 1:
        raise ValueError("expected a 25-character key with exactly one N")
    p = k.index("N")
    rest = k.replace("N", "")
    digits = CHARS[p] + rest
    n = 0
    for ch in digits:
        n = n * 24 + CHARS.index(ch)
    b = bytearray(n.to_bytes(15, "little"))
    b[14] |= 0x08
    return bytes(KEY_OFFSET) + bytes(b) + bytes(164 - KEY_OFFSET - 15)
