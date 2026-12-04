"""CPU capability checks for x64 Windows 10.

Requirements (Windows 8.1+ x64): long mode (LM), CMPXCHG16B (CX16),
LAHF/SAHF in 64-bit mode (LAHF_LM), PREFETCHW, plus NX/PAE/SSE2 (which
32-bit Windows 10 already needs, so every source machine has them).

PREFETCHW caveat: Intel only started reporting PREFETCHW in CPUID
(leaf 0x80000001 ECX bit 8) with Broadwell, yet Windows 10 x64 runs on
Core 2 through Haswell. So a missing PREFETCHW bit on Intel is a pass-with-note;
on other vendors it's a blocker. (See DESIGN.md §5.)
"""
from __future__ import annotations

import ctypes
import re
import struct
import sys
from dataclasses import dataclass, field
from typing import Callable, Optional

CPUID_X86 = bytes.fromhex(
    "55" "89E5" "53" "57"            # push ebp; mov ebp,esp; push ebx; push edi
    "8B4508" "8B4D0C"                # mov eax,[ebp+8]; mov ecx,[ebp+12]
    "0FA2"                           # cpuid
    "8B7D10"                         # mov edi,[ebp+16]
    "8907" "895F04" "894F08" "89570C"  # store eax,ebx,ecx,edx
    "5F" "5B" "5D" "C3")             # pop edi; pop ebx; pop ebp; ret
CPUID_X64 = bytes.fromhex(
    "53"                             # push rbx
    "89C8" "89D1"                    # mov eax,ecx; mov ecx,edx   (win64: rcx=leaf, rdx=subleaf, r8=out)
    "0FA2"                           # cpuid
    "418900" "41895804" "41894808" "4189500C"  # store eax,ebx,ecx,edx to [r8..]
    "5B" "C3")                       # pop rbx; ret


@dataclass
class CpuFacts:
    source: str                          # "cpuid" | "procfs" | "offline-inferred" | "unknown"
    vendor: Optional[str] = None
    brand: Optional[str] = None
    family: Optional[int] = None
    model: Optional[int] = None
    stepping: Optional[int] = None
    flags: dict = field(default_factory=dict)   # lm, cx16, lahf_lm, prefetchw, nx, sse2, pae -> bool | None
    notes: list[str] = field(default_factory=list)


def decode(regs: Callable[[int, int], tuple[int, int, int, int]]) -> CpuFacts:
    """Decode features from a cpuid(leaf, subleaf) -> (eax, ebx, ecx, edx) function."""
    eax, ebx, ecx, edx = regs(0, 0)
    vendor = struct.pack("<III", ebx, edx, ecx).decode("ascii", "replace")
    max_leaf = eax
    f = CpuFacts("cpuid", vendor=vendor)
    if max_leaf >= 1:
        a, b, c, d = regs(1, 0)
        fam = (a >> 8) & 0xF
        mod = (a >> 4) & 0xF
        if fam in (6, 15):
            mod |= ((a >> 16) & 0xF) << 4
        if fam == 15:
            fam += (a >> 20) & 0xFF
        f.family, f.model, f.stepping = fam, mod, a & 0xF
        f.flags["cx16"] = bool(c >> 13 & 1)
        f.flags["sse2"] = bool(d >> 26 & 1)
        f.flags["pae"] = bool(d >> 6 & 1)
    maxext = regs(0x80000000, 0)[0]
    if maxext >= 0x80000001:
        a, b, c, d = regs(0x80000001, 0)
        f.flags["lm"] = bool(d >> 29 & 1)
        f.flags["nx"] = bool(d >> 20 & 1)
        f.flags["lahf_lm"] = bool(c & 1)
        f.flags["prefetchw"] = bool(c >> 8 & 1)
    else:
        f.flags.update(lm=False, nx=False, lahf_lm=False, prefetchw=False)
    if maxext >= 0x80000004:
        raw = b"".join(struct.pack("<IIII", *regs(l, 0)) for l in (0x80000002, 0x80000003, 0x80000004))
        f.brand = raw.split(b"\0", 1)[0].decode("ascii", "replace").strip()
    return f


def from_procfs(text: str) -> CpuFacts:
    first = text.split("\n\n", 1)[0]
    kv = {}
    for line in first.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            kv[k.strip()] = v.strip()
    fl = set(kv.get("flags", "").split())
    f = CpuFacts("procfs", vendor=kv.get("vendor_id"), brand=kv.get("model name"))
    for k in ("cpu family", "model", "stepping"):
        if kv.get(k, "").isdigit():
            setattr(f, {"cpu family": "family", "model": "model", "stepping": "stepping"}[k], int(kv[k]))
    f.flags = {"lm": "lm" in fl, "cx16": "cx16" in fl, "lahf_lm": "lahf_lm" in fl,
               "prefetchw": "3dnowprefetch" in fl or "prefetchw" in fl, "nx": "nx" in fl,
               "sse2": "sse2" in fl, "pae": "pae" in fl}
    return f


def cpuid_live() -> Optional[CpuFacts]:
    """Run CPUID in-process on Windows (x86 or x64 Python). Returns None elsewhere.

    Uses a few bytes of machine code in a VirtualAlloc'd executable page (the
    same technique py-cpuinfo uses). Verified by Windows CI with 64-bit and 32-bit (WOW64)
    Python; not yet on a 32-bit OS (TR-005).
    """
    if sys.platform != "win32":
        return None
    import platform
    is64 = struct.calcsize("P") == 8
    code = CPUID_X64 if is64 else CPUID_X86
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
    k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
    k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
    mem = k32.VirtualAlloc(None, 4096, 0x3000, 0x04)  # MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE
    if not mem:
        return None
    try:
        ctypes.memmove(mem, code, len(code))
        old = ctypes.c_uint32()
        if not k32.VirtualProtect(mem, 4096, 0x20, ctypes.byref(old)):  # PAGE_EXECUTE_READ
            return None
        proto = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32 * 4))
        fn = proto(mem)

        def regs(leaf: int, sub: int) -> tuple[int, int, int, int]:
            out = (ctypes.c_uint32 * 4)()
            fn(leaf, sub, ctypes.byref(out))
            return out[0], out[1], out[2], out[3]
        facts = decode(regs)
        facts.notes.append(f"cpuid via {'x64' if is64 else 'x86'} shim on {platform.platform()}")
        return facts
    finally:
        k32.VirtualFree(mem, 0, 0x8000)


# ---------------------------------------------------------------------------
# Offline inference from the CPU name Windows recorded (SYSTEM\...\Enum\ACPI)
# ---------------------------------------------------------------------------

_NO_X64 = [
    r"Atom\(TM\) CPU N2[78]0", r"Atom\(TM\) CPU Z5[0-6]0", r"Pentium\(R\) M ", r"Celeron\(R\) M processor\s+[34]\d\d",
    r"Genuine Intel\(R\) CPU\s+[TLU]2\d\d\d", r"Core\(TM\) Duo CPU\s+[TLU]2", r"Core\(TM\) Solo", r"Athlon\(tm\) XP",
    r"Athlon\(TM\) XP", r"VIA C7", r"VIA Esther", r"Geode", r"Pentium\(R\) III",
]
_CORE2_PLUS = [r"Core\(TM\)2", r"Core\(TM\) i[3579]", r"Core\(TM\) [mM]\d", r"Xeon", r"Pentium\(R\) Dual", r"Pentium\(R\) CPU [GBN]\d",
               r"Pentium\(R\) CPU [ET]\d", r"Celeron\(R\) CPU [EGBN]\d", r"Celeron\(R\) CPU\s+[ENJ]\d", r"Celeron\(R\) [GN]\d",
               r"Ryzen", r"Phenom", r"Athlon\(tm\) II", r"Athlon\(TM\) II", r"A\d+-\d+", r"E\d-\d+ APU", r"FX\(tm\)", r"Atom\(TM\) CPU [DZ]\d",
               r"Atom\(TM\) CPU N[45]\d\d", r"Atom\(TM\) x[57]-Z", r"Pentium\(R\) Silver", r"Celeron\(R\) N\d", r"Pentium\(R\) Gold"]


def infer_from_name(acpi_name: str) -> CpuFacts:
    """acpi_name like 'GenuineIntel_-_x86_Family_6_Model_42_-_Intel(R)_Core(TM)_i5-2400_CPU_@_3.10GHz'."""
    f = CpuFacts("offline-inferred")
    m = re.match(r"(?P<vendor>[A-Za-z]+)_-_x86_Family_(?P<fam>\d+)_Model_(?P<model>\d+)_-_(?P<brand>.*)$", acpi_name)
    if m:
        f.vendor = m["vendor"]
        f.family, f.model = int(m["fam"]), int(m["model"])
        f.brand = m["brand"].replace("_", " ").strip()
    else:
        f.brand = acpi_name.replace("_", " ")
    brand = f.brand or ""
    if any(re.search(p, brand) for p in _NO_X64):
        f.flags = {"lm": False}
        f.notes.append("CPU model is known not to support x64")
    elif any(re.search(p, brand) for p in _CORE2_PLUS):
        amd = (f.vendor or "").startswith("AuthenticAMD") or bool(re.search(r"AMD|Ryzen|Phenom|Athlon|FX\(tm\)", brand))
        # Every AMD family matched here (K10 and later) has PREFETCHW; for Intel the bit's
        # absence before Broadwell is harmless (see evaluate), so record False.
        f.flags = {"lm": True, "cx16": True, "lahf_lm": True, "prefetchw": amd}
        if not f.vendor:
            f.vendor = "AuthenticAMD" if amd else "GenuineIntel"
        f.notes.append("CPU family supports x64, CX16 and LAHF/SAHF (inferred from model name; verify live)")
    else:
        f.notes.append("can't infer x64 support from the model name; run the live check on the machine")
    return f


@dataclass
class CpuVerdict:
    status: str           # pass | fail | warn | unknown
    reason_code: Optional[str]
    message: str


def evaluate(f: CpuFacts) -> list[tuple[str, CpuVerdict]]:
    """Return [(check_id, verdict)] for the four x64 requirements."""
    out = []
    intel = (f.vendor or "").startswith("GenuineIntel")

    def flag(name: str) -> Optional[bool]:
        return f.flags.get(name)

    for cid, name, code, label in (("cpu.long_mode", "lm", "cpu.no_long_mode", "64-bit long mode"),
                                   ("cpu.cmpxchg16b", "cx16", "cpu.no_cmpxchg16b", "CMPXCHG16B"),
                                   ("cpu.lahf_sahf", "lahf_lm", "cpu.no_lahf_sahf", "LAHF/SAHF in 64-bit mode")):
        v = flag(name)
        if v is True:
            out.append((cid, CpuVerdict("pass", None, f"{label}: supported")))
        elif v is False:
            out.append((cid, CpuVerdict("fail", code, f"{label}: NOT supported; x64 Windows 10 can't run on this CPU")))
        else:
            out.append((cid, CpuVerdict("unknown", None, f"{label}: unknown ({f.source}); run the live check on the machine")))
    v = flag("prefetchw")
    if v is True:
        out.append(("cpu.prefetchw", CpuVerdict("pass", None, "PREFETCHW: supported")))
    elif v is False and intel:
        out.append(("cpu.prefetchw", CpuVerdict("pass", None,
                                                "PREFETCHW: not reported; normal for Intel before Broadwell, and Windows 10 x64 runs on these CPUs"
                                                if f.source == "cpuid" else
                                                "PREFETCHW: not needed for this Intel CPU family (Windows 10 x64 runs on Intel CPUs that don't report it)")))
    elif v is False:
        out.append(("cpu.prefetchw", CpuVerdict("fail", "cpu.no_prefetchw", "PREFETCHW: NOT supported; x64 Windows 10 can't run on this CPU")))
    else:
        out.append(("cpu.prefetchw", CpuVerdict("unknown", None, f"PREFETCHW: unknown ({f.source})")))
    return out
