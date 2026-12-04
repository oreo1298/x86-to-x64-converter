import os
import struct

from x2x.assess import cpu
from x2x.core import exefmt, peinfo

DATA = os.path.join(os.path.dirname(__file__), "..", "data", "pe")


def test_real_pe_files():
    for name, mach, plus in (("x2xtest32.exe", "i386", False), ("x2xtest64.exe", "amd64", True)):
        b = open(os.path.join(DATA, name), "rb").read()
        i = exefmt.classify(b[:4096], name)
        assert (i.kind, i.machine, i.pe_plus) == ("pe", mach, plus)
        assert i.runs_on_x64 is True
        vs = peinfo.version_strings(b)
        assert vs["CompanyName"] == "x2x Test Corp" and vs["FileVersion"] == "1.2.3.4"
        assert not peinfo.is_microsoft(vs)


def test_16bit_and_drivers():
    assert exefmt.classify(exefmt.build_ne(), "old.exe").kind == "ne"
    assert exefmt.classify(exefmt.build_mz_dos(), "dos.exe").kind == "mz"
    assert exefmt.classify(b"\xB4\x09\xCD\x21", "HELLO.COM").kind == "com"
    assert exefmt.classify(b"plain text", "readme.txt").kind == "not_exe"
    drv = exefmt.classify(exefmt.build_pe(0x14C, subsystem=1), "x.sys")
    assert drv.subsystem == "native" and drv.runs_on_x64 is False
    for k in ("ne", "mz", "com"):
        assert exefmt.ExeInfo(k).runs_on_x64 is False


def test_clr_flags():
    anycpu = exefmt.classify(exefmt.build_pe(0x14C, clr_flags=exefmt.COMIMAGE_FLAGS_ILONLY), "a.exe")
    x86req = exefmt.classify(exefmt.build_pe(0x14C, clr_flags=exefmt.COMIMAGE_FLAGS_ILONLY | exefmt.COMIMAGE_FLAGS_32BITREQUIRED), "b.exe")
    assert anycpu.clr and anycpu.is_il_only_anycpu
    assert x86req.clr and not x86req.is_il_only_anycpu


def _fake_cpuid(vendor, lm=True, cx16=True, lahf=True, pf=True):
    def regs(leaf, sub):
        if leaf == 0:
            b, d, c = struct.unpack("<III", vendor.encode())
            return (0xD, b, c, d)
        if leaf == 1:
            return (0x000306A9, 0, (1 << 13) if cx16 else 0, (1 << 26) | (1 << 6))
        if leaf == 0x80000000:
            return (0x80000004, 0, 0, 0)
        if leaf == 0x80000001:
            return (0, 0, (1 if lahf else 0) | ((1 << 8) if pf else 0), ((1 << 29) if lm else 0) | (1 << 20))
        raw = b"Fake CPU @ 1.00GHz".ljust(48, b"\0")
        i = leaf - 0x80000002
        return struct.unpack("<IIII", raw[16 * i:16 * i + 16])
    return regs


def test_cpu_decode_and_evaluate():
    f = cpu.decode(_fake_cpuid("GenuineIntel", pf=False))
    assert f.vendor == "GenuineIntel" and f.family == 6 and f.model == 0x3A and f.brand == "Fake CPU @ 1.00GHz"
    res = dict(cpu.evaluate(f))
    assert all(v.status == "pass" for v in res.values())   # Intel w/o PREFETCHW bit passes
    res = dict(cpu.evaluate(cpu.decode(_fake_cpuid("AuthenticAMD", pf=False))))
    assert res["cpu.prefetchw"].reason_code == "cpu.no_prefetchw"
    res = dict(cpu.evaluate(cpu.decode(_fake_cpuid("AuthenticAMD", lm=False, cx16=False, lahf=False))))
    assert res["cpu.long_mode"].status == "fail" and res["cpu.cmpxchg16b"].reason_code == "cpu.no_cmpxchg16b"


def test_cpu_offline_inference():
    f = cpu.infer_from_name("GenuineIntel_-_x86_Family_6_Model_28_-_Intel(R)_Atom(TM)_CPU_N270___@_1.60GHz")
    assert f.flags == {"lm": False}
    f = cpu.infer_from_name("GenuineIntel_-_x86_Family_6_Model_42_-_Intel(R)_Core(TM)_i5-2400_CPU_@_3.10GHz")
    assert f.flags["lm"] and f.family == 6 and f.model == 42
    f = cpu.infer_from_name("AuthenticAMD_-_x86_Family_15_Model_47_-_AMD_Athlon(tm)_64_Processor_3200+")
    assert f.flags == {}   # early Athlon 64: can't tell CX16/LAHF from the name
