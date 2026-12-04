"""LSA boot key transplant (DESIGN §6.6).

SAM password hashes and SECURITY's LSA secrets are encrypted under keys derived
from the boot key ("syskey"), which Windows stores scrambled in the *class names*
of SYSTEM\\ControlSet00N\\Control\\Lsa\\{JD,Skew1,GBG,Data}. We carry SAM and
SECURITY from the x86 install unchanged, so the new x64 SYSTEM must carry the
x86 boot key: copy those four class names, byte for byte, into every control
set of the target.

The key itself is never written to logs or the plan: only a fingerprint
(first 8 bytes of SHA-256 of the unscrambled key, hex).
"""
from __future__ import annotations

import hashlib
from typing import Optional

from x2x.hive.values import dword

LSA_PARTS = ("JD", "Skew1", "GBG", "Data")
# Order in which the unscrambled key takes bytes from the scrambled class-name bytes.
PERMUTATION = (0x8, 0x5, 0x4, 0x2, 0xB, 0x9, 0xD, 0x3, 0x0, 0x6, 0x1, 0xC, 0xE, 0xA, 0xF, 0x7)


class BootKeyError(Exception):
    pass


def _child(node, name: str):
    if hasattr(node, "child"):
        return node.child(name)
    return node.subkey(name)


def _path(node, path: str):
    for part in [p for p in path.split("\\") if p]:
        if node is None:
            return None
        node = _child(node, part)
    return node


def _value(node, name: str):
    if hasattr(node, "value"):
        return node.value(name)
    for v in node.iter_values():
        if v.name.lower() == name.lower():
            return v
    return None


def control_sets(root) -> list[str]:
    """ControlSetNNN names to touch: every one that exists, plus any that Select refers to."""
    names = {c.name for c in root.iter_children() if c.name.lower().startswith("controlset") and c.name[10:].isdigit()}
    sel = _child(root, "Select")
    if sel is not None:
        for vn in ("Current", "Default", "LastKnownGood", "Failed"):
            v = _value(sel, vn)
            n = dword(v.data) if v is not None else None
            if n:
                names.add(f"ControlSet{n:03d}")
    return sorted(names, key=str.lower)


def current_control_set(root) -> str:
    sel = _child(root, "Select")
    v = _value(sel, "Current") if sel is not None else None
    n = dword(v.data) if v is not None else None
    if not n:
        raise BootKeyError("SYSTEM\\Select\\Current is missing")
    return f"ControlSet{n:03d}"


def scrambled_parts(root, control_set: str) -> dict[str, bytes]:
    """Raw class-name bytes of the four Lsa keys in one control set."""
    lsa = _path(root, f"{control_set}\\Control\\Lsa")
    if lsa is None:
        raise BootKeyError(f"{control_set}\\Control\\Lsa is missing")
    out = {}
    for part in LSA_PARTS:
        k = _child(lsa, part)
        if k is None:
            raise BootKeyError(f"{control_set}\\Control\\Lsa\\{part} is missing")
        raw = k.class_raw
        if not raw:
            raise BootKeyError(f"{control_set}\\Control\\Lsa\\{part} has no class name")
        out[part] = bytes(raw)
    return out


def unscramble(parts: dict[str, bytes]) -> bytes:
    """The 16-byte boot key from the four raw class names (UTF-16LE hex, 8 digits each)."""
    try:
        hexs = "".join(parts[p].decode("utf-16-le").rstrip("\0") for p in LSA_PARTS)
        scrambled = bytes.fromhex(hexs)
    except (UnicodeDecodeError, ValueError) as e:
        raise BootKeyError(f"Lsa class names aren't hex: {e}") from None
    if len(scrambled) != 16:
        raise BootKeyError(f"Lsa class names give {len(scrambled)} bytes, expected 16")
    return bytes(scrambled[i] for i in PERMUTATION)


def fingerprint(key: bytes) -> str:
    return hashlib.sha256(key).digest()[:8].hex()


def read_boot_key(root) -> tuple[bytes, dict[str, bytes]]:
    """(boot key, raw parts) of a SYSTEM hive root, checking every control set agrees."""
    cur = current_control_set(root)
    parts = scrambled_parts(root, cur)
    key = unscramble(parts)
    for cs in control_sets(root):
        if cs.lower() == cur.lower() or _path(root, f"{cs}\\Control\\Lsa") is None:
            continue
        other = unscramble(scrambled_parts(root, cs))
        if other != key:
            raise BootKeyError(f"{cs} carries a different boot key than {cur}: the source SYSTEM hive is inconsistent")
    return key, parts


def transplant(src_root, dst_root) -> dict:
    """Set the source's boot key in every control set of `dst_root` (an Overlay or MemKey tree).

    Returns a record for the plan: control sets touched and fingerprints (never the key).
    """
    key, parts = read_boot_key(src_root)
    try:
        before = fingerprint(read_boot_key(dst_root)[0])
    except BootKeyError:
        before = None
    touched = []
    for cs in control_sets(dst_root):
        lsa = _path(dst_root, f"{cs}\\Control\\Lsa")
        if lsa is None:
            continue                       # Select may name a set the image doesn't have (e.g. Failed)
        for part in LSA_PARTS:
            k = _child(lsa, part)
            if k is None:
                raise BootKeyError(f"target {cs}\\Control\\Lsa\\{part} is missing: not a usable SYSTEM hive")
            if hasattr(k, "set_attr"):
                k.set_attr("class_raw", parts[part])
            else:
                k.class_raw = parts[part]
        touched.append(cs)
    if not touched:
        raise BootKeyError("target SYSTEM has no control set with Control\\Lsa")
    after_key, _ = read_boot_key(dst_root)
    if after_key != key:
        raise BootKeyError("boot key did not take in the target (read-back mismatch)")
    return {"control_sets": touched, "source_fingerprint": fingerprint(key), "target_fingerprint_before": before,
            "target_fingerprint_after": fingerprint(after_key)}


def boot_key_fingerprint(system_hive) -> Optional[str]:
    """Fingerprint of a reader Hive's boot key, or None if it can't be read (for assess/verify)."""
    try:
        return fingerprint(read_boot_key(system_hive.root)[0])
    except BootKeyError:
        return None
