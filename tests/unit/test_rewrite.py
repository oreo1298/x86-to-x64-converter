"""Path rewriter (DESIGN §6.4): every form a 32-bit app writes a path in."""
import os

import pytest

from x2x.core.paths import WinEnv
from x2x.core.rewrite import (ChainNames, DictNames, PathRewriter, SourceNames, is_83, relocated_names,
                              target_env_x64)
from x2x.core.srcview import SourceView

PF, PF86 = "C:\\Program Files", "C:\\Program Files (x86)"
RELOC = {
    PF + "\\Acme": PF86 + "\\Acme",
    PF + "\\Acme Tools": PF86 + "\\Acme Tools",
    PF + "\\Common Files\\Acme Shared": PF86 + "\\Common Files\\Acme Shared",
    "C:\\Windows\\System32\\acmeocx.ocx": "C:\\Windows\\SysWOW64\\acmeocx.ocx",
    "C:\\Windows\\System32\\acme long name.dll": "C:\\Windows\\SysWOW64\\acme long name.dll",
}
SHORT = {
    "program files": "PROGRA~1",
    "program files\\acme tools": "ACMETO~1",
    "program files\\common files": "COMMON~1",
    "program files\\common files\\acme shared": "ACMESH~1",
    "windows\\system32\\acme long name.dll": "ACMELO~1.DLL",
}


@pytest.fixture(scope="module")
def src_view(tmp_path_factory):
    root = tmp_path_factory.mktemp("vol")
    for d in ("Program Files/Acme/bin", "Program Files/Acme Tools", "Program Files/AcmeX",
              "Program Files/Common Files/Acme Shared", "Windows/System32", "Users/Alice"):
        os.makedirs(root / d, exist_ok=True)
    for f in ("Program Files/Acme/acme.exe", "Program Files/Acme Tools/t.exe", "Windows/System32/acmeocx.ocx",
              "Windows/System32/acme long name.dll", "Windows/System32/kernel32.dll"):
        (root / f).write_bytes(b"MZ")
    return SourceView(str(root), shortnames=SHORT)


@pytest.fixture(scope="module")
def rw(src_view):
    src = SourceNames(src_view)
    dst = ChainNames(DictNames({"C:": {"Program Files": "PROGRA~1", "Program Files (x86)": "PROGRA~2", "Windows": None},
                                PF86: {"Common Files": "COMMON~1"}}),
                     relocated_names(RELOC, src))
    return PathRewriter(RELOC, WinEnv.defaults_x86(), src_names=src, dst_names=dst)


CASES = [
    # quoted with arguments
    ('"C:\\Program Files\\Acme\\acme.exe" /run', '"C:\\Program Files (x86)\\Acme\\acme.exe" /run'),
    # unquoted with arguments: the source listing says where the name ends
    ("C:\\Program Files\\Acme\\acme.exe /run", "C:\\Program Files (x86)\\Acme\\acme.exe /run"),
    # longest existing name wins
    ("C:\\Program Files\\Acme Tools\\t.exe", "C:\\Program Files (x86)\\Acme Tools\\t.exe"),
    ("C:\\Program Files\\Acme", "C:\\Program Files (x86)\\Acme"),
    ("C:\\Program Files\\Acme\\", "C:\\Program Files (x86)\\Acme\\"),
    # env forms
    ("%ProgramFiles%\\Acme\\acme.exe", "%ProgramFiles(x86)%\\Acme\\acme.exe"),
    ("%PROGRAMFILES%\\Acme", "%ProgramFiles(x86)%\\Acme"),
    ("%CommonProgramFiles%\\Acme Shared\\s.dll", "%CommonProgramFiles(x86)%\\Acme Shared\\s.dll"),
    ("%ProgramFiles%\\Common Files\\Acme Shared\\s.dll", "%ProgramFiles(x86)%\\Common Files\\Acme Shared\\s.dll"),
    ("%SystemDrive%\\Program Files\\Acme", "%SystemDrive%\\Program Files (x86)\\Acme"),
    ("%SystemRoot%\\System32\\acmeocx.ocx", "%SystemRoot%\\SysWOW64\\acmeocx.ocx"),
    ("%windir%\\system32\\ACMEOCX.OCX", "%windir%\\SysWOW64\\ACMEOCX.OCX"),
    ("\\SystemRoot\\System32\\acmeocx.ocx", "\\SystemRoot\\SysWOW64\\acmeocx.ocx"),
    # NT prefixes, separators
    ("\\??\\C:\\Program Files\\Acme\\a.sys", "\\??\\C:\\Program Files (x86)\\Acme\\a.sys"),
    ("\\\\?\\C:\\Program Files\\Acme", "\\\\?\\C:\\Program Files (x86)\\Acme"),
    ("C:/Program Files/Acme/acme.exe", "C:/Program Files (x86)/Acme/acme.exe"),
    ("C:\\\\Program Files\\\\Acme\\\\acme.exe", "C:\\\\Program Files (x86)\\\\Acme\\\\acme.exe"),
    # resource refs, URLs, lists
    ("@C:\\Program Files\\Acme\\res.dll,-101", "@C:\\Program Files (x86)\\Acme\\res.dll,-101"),
    ("file:///C:/Program%20Files/Acme/help.htm", "file:///C:/Program%20Files%20(x86)/Acme/help.htm"),
    ("C:\\Windows\\system32;C:\\Program Files\\Acme\\bin;C:\\Program Files\\Acme Tools",
     "C:\\Windows\\system32;C:\\Program Files (x86)\\Acme\\bin;C:\\Program Files (x86)\\Acme Tools"),
    ("rundll32.exe C:\\Windows\\System32\\acme long name.dll,Entry",
     "rundll32.exe C:\\Windows\\SysWOW64\\acme long name.dll,Entry"),
    # 8.3: resolved against source short names, re-shortened with the target's real ones
    ("C:\\PROGRA~1\\ACMETO~1\\t.exe", "C:\\PROGRA~2\\ACMETO~1\\t.exe"),
    ("C:\\PROGRA~1\\Acme\\acme.exe", "C:\\PROGRA~2\\Acme\\acme.exe"),
    ("C:\\PROGRA~1\\COMMON~1\\ACMESH~1\\s.dll", "C:\\PROGRA~2\\COMMON~1\\ACMESH~1\\s.dll"),
    ("C:\\WINDOWS\\SYSTEM32\\ACMELO~1.DLL", "C:\\WINDOWS\\SysWOW64\\ACMELO~1.DLL"),
    # case of unchanged components and the drive letter is kept
    ("c:\\program files\\acme\\acme.exe", "c:\\Program Files (x86)\\acme\\acme.exe"),
]


@pytest.mark.parametrize("before,after", CASES)
def test_rewrites(rw, before, after):
    r = rw.rewrite(before)
    assert r.text == after
    assert r.changes and not r.skipped


@pytest.mark.parametrize("s", [
    "C:\\Program Files\\AcmeX\\a.exe",            # not relocated, shares a prefix
    "C:\\Program Files\\Acme.old\\a.exe",         # no boundary after the name
    "C:\\Windows\\System32\\kernel32.dll",
    "D:\\Program Files\\Acme",                    # another volume
    "XC:\\Program Files\\Acme",                   # inside another token
    "\\\\server\\share\\Program Files\\Acme",     # UNC
    "Program Files\\Acme",                        # relative
    "%ProgramFiles%\\AcmeX",
    "",
])
def test_leaves_alone(rw, s):
    r = rw.rewrite(s)
    assert r.text == s and not r.changes


def test_custom_variable_left_for_its_definition():
    env = WinEnv.defaults_x86()
    env.vars["ACME_HOME"] = PF + "\\Acme"
    rw = PathRewriter(RELOC, env)
    r = rw.rewrite("%ACME_HOME%\\bin\\a.exe")
    assert r.text == "%ACME_HOME%\\bin\\a.exe" and not r.changes
    # ...and the definition itself is rewritten where it lives (Environment key)
    assert rw.rewrite(PF + "\\Acme").text == PF86 + "\\Acme"


def test_short_name_never_guessed(src_view):
    rw = PathRewriter(RELOC, WinEnv.defaults_x86(), src_names=SourceNames(src_view))   # no target names
    r = rw.rewrite("C:\\PROGRA~1\\ACMETO~1\\t.exe")
    assert r.text == "C:\\PROGRA~1\\ACMETO~1\\t.exe" and not r.changes
    assert any("never guessed" in x for x in r.skipped)


def test_ambiguous_unquoted_without_listing():
    rw = PathRewriter({PF + "\\Acme": PF86 + "\\Acme"}, WinEnv.defaults_x86())
    r = rw.rewrite("C:\\Program Files\\Acme Tools\\t.exe")
    assert r.text == "C:\\Program Files\\Acme Tools\\t.exe" and r.skipped
    # quoted (or followed by a separator) is unambiguous
    assert rw.rewrite('"C:\\Program Files\\Acme" /x').text == '"C:\\Program Files (x86)\\Acme" /x'
    assert rw.rewrite("C:\\Program Files\\Acme\\a.exe -x").text == "C:\\Program Files (x86)\\Acme\\a.exe -x"


def test_several_in_one_string_and_records(rw):
    r = rw.rewrite('"C:\\Program Files\\Acme\\a.exe" --plugin="%ProgramFiles%\\Acme Tools\\p.dll"')
    assert r.text == '"C:\\Program Files (x86)\\Acme\\a.exe" --plugin="%ProgramFiles(x86)%\\Acme Tools\\p.dll"'
    assert [c.as_dict() for c in r.changes] == [
        {"before": "C:\\Program Files\\Acme", "after": "C:\\Program Files (x86)\\Acme", "rule": PF + "\\Acme"},
        {"before": "%ProgramFiles%\\Acme Tools", "after": "%ProgramFiles(x86)%\\Acme Tools", "rule": PF + "\\Acme Tools"},
    ]


def test_idempotent(rw):
    for before, after in CASES:
        assert rw.rewrite(after).text == after


def test_relocated_lookup(rw):
    assert rw.relocated("c:\\program files\\acme\\bin\\a.exe") == PF86 + "\\Acme\\bin\\a.exe"
    assert rw.relocated("C:\\Program Files\\AcmeX") is None


def enc(s: str) -> bytes:
    return s.encode("utf-16-le")


def test_rewrite_value_types(rw):
    new, r = rw.rewrite_value(1, enc("C:\\Program Files\\Acme\\a.exe\0"))
    assert new == enc("C:\\Program Files (x86)\\Acme\\a.exe\0")
    new, r = rw.rewrite_value(2, enc("%ProgramFiles%\\Acme\0") + b"\x00")    # odd trailing byte kept
    assert new == enc("%ProgramFiles(x86)%\\Acme\0") + b"\x00"
    new, r = rw.rewrite_value(7, enc("C:\\Program Files\\Acme\0x\0C:\\Program Files\\Acme Tools\0\0"))
    assert new == enc("C:\\Program Files (x86)\\Acme\0x\0C:\\Program Files (x86)\\Acme Tools\0\0")
    assert len(r.changes) == 2
    assert rw.rewrite_value(1, enc("nothing here\0")) == (None, rw.rewrite_value(1, enc("nothing here\0"))[1])
    # binary: never rewritten, mentions reported (UTF-16 at an odd offset, and 8-bit)
    blob = b"\x01" + enc("C:\\Program Files\\Acme\\a.exe") + b"\x00\x00" + b"c:\\windows\\system32\\acmeocx.ocx"
    new, r = rw.rewrite_value(3, blob)
    assert new is None
    assert r.skipped == ["binary data mentions C:\\Program Files\\Acme",
                         "binary data mentions C:\\Windows\\System32\\acmeocx.ocx"]
    assert rw.rewrite_value(4, b"\x01\x00\x00\x00")[1].skipped == []


def test_target_env_and_is_83():
    t = target_env_x64(WinEnv.defaults_x86())
    assert t["ProgramFiles(x86)"] == PF86 and t["CommonProgramFiles(x86)"] == PF86 + "\\Common Files"
    assert t["SystemRoot"] == "C:\\Windows"
    assert is_83("SysWOW64") and is_83("acme.ocx") and is_83("Acme")
    assert not is_83("Program Files") and not is_83("acmeocx_long.ocx") and not is_83("a.b.c") and not is_83("x.html")
