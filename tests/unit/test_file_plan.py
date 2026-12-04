"""File relocation planner (DESIGN §7.1) and the wimlib listing it reads the image with."""
import os
import shutil
import subprocess

import pytest

from x2x.core.srcview import SourceView
from x2x.core.wimtool import WimEntry, list_image, parse_detailed
from x2x.plan.files import FilePlanner, PathListing, ViewListing

SRC_FILES = [
    "Windows\\System32\\kernel32.dll", "Windows\\System32\\acme32.dll", "Windows\\System32\\drivers\\acme.sys",
    "Windows\\System32\\drivers\\etc\\hosts", "Windows\\System32\\drivers\\etc\\acme.conf",
    "Windows\\System32\\config\\SOFTWARE",
    "Windows\\System32\\config\\systemprofile\\AppData\\Roaming\\Microsoft\\Protect\\S-1-5-18\\key",
    "Windows\\System32\\ntvdm.exe", "Windows\\Fonts\\acme.ttf", "Windows\\Fonts\\arial.ttf", "Windows\\WinSxS\\x",
    "Program Files\\Acme\\a.exe", "Program Files\\Internet Explorer\\iexplore.exe",
    "Program Files\\Internet Explorer\\Plugins\\acmeplug.dll", "Program Files\\Common Files\\Acme\\c.dll",
    "Program Files\\WindowsApps\\pkg\\p.exe", "ProgramData\\Acme\\cfg.ini",
    "ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Acme\\Acme.lnk",
    "ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\r", "ProgramData\\Microsoft\\Crypto\\RSA\\MachineKeys\\k1",
    "Users\\alice\\NTUSER.DAT", "Users\\Public\\Documents\\shared.txt", "Users\\Default\\NTUSER.DAT",
    "Data\\x.txt", "pagefile.sys",
]
IMAGE = [
    "Windows\\System32\\kernel32.dll", "Windows\\SysWOW64\\kernel32.dll", "Windows\\System32\\drivers\\etc\\hosts",
    "Windows\\System32\\config\\SOFTWARE", "Windows\\Fonts\\arial.ttf", "Windows\\WinSxS\\y",
    "Program Files\\Internet Explorer\\iexplore.exe", "Program Files (x86)\\Internet Explorer\\iexplore.exe",
    "Program Files\\Common Files\\System\\x", "Program Files (x86)\\Common Files\\System\\x",
    "Program Files\\WindowsApps\\x", "ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Accessories\\x.lnk",
    "ProgramData\\Microsoft\\Crypto\\RSA\\MachineKeys\\imgkey", "Users\\Public\\desktop.ini", "Users\\Default\\NTUSER.DAT",
]


@pytest.fixture
def source(tmp_path):
    root = tmp_path / "vol"
    for f in SRC_FILES:
        p = root.joinpath(*f.split("\\"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"x" * 10)
    os.symlink("Users", root / "Documents and Settings")
    return ViewListing(SourceView(str(root)))


def image():
    return PathListing([(p, False, 1) for p in IMAGE] + [("Documents and Settings", False, 0, None, True)])


def carries(plan):
    return {c.src: (c.dst, c.how) for c in plan.carries}


def test_image_as_baseline(source):
    plan = FilePlanner(source, image()).run()
    assert plan.mode == "image-as-baseline"
    assert plan.moved_aside == ["Documents and Settings", "Program Files", "ProgramData", "Users", "Windows"]
    assert plan.os_files == ["pagefile.sys"]
    assert carries(plan) == {
        "Program Files\\Acme": ("Program Files (x86)\\Acme", "rename"),
        "Program Files\\Common Files\\Acme": ("Program Files (x86)\\Common Files\\Acme", "rename"),
        "Program Files\\Internet Explorer\\Plugins": ("Program Files (x86)\\Internet Explorer\\Plugins", "rename"),
        "ProgramData\\Acme": ("ProgramData\\Acme", "rename"),
        "ProgramData\\Microsoft\\Crypto": ("ProgramData\\Microsoft\\Crypto", "rename"),
        "ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Acme": ("ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Acme", "rename"),
        "Users\\alice": ("Users\\alice", "rename"),
        "Users\\Public": ("Users\\Public", "rename"),
        "Windows\\Fonts\\acme.ttf": ("Windows\\Fonts\\acme.ttf", "copy"),
        "Windows\\System32\\acme32.dll": ("Windows\\SysWOW64\\acme32.dll", "copy"),
        "Windows\\System32\\config\\systemprofile\\AppData\\Roaming\\Microsoft\\Protect":
            ("Windows\\System32\\config\\systemprofile\\AppData\\Roaming\\Microsoft\\Protect", "copy"),
        "Windows\\System32\\drivers\\etc\\acme.conf": ("Windows\\System32\\drivers\\etc\\acme.conf", "copy"),
        "Windows\\System32\\drivers\\etc\\hosts": ("Windows\\System32\\drivers\\etc\\hosts", "copy"),
        "Windows\\System32\\ntvdm.exe": ("Windows\\SysWOW64\\ntvdm.exe", "copy"),   # no baseline: carried
    }
    assert plan.set_aside == ["ProgramData\\Microsoft\\Crypto", "Users\\Public", "Windows\\System32\\drivers\\etc\\hosts"]
    left = {x["path"] for x in plan.left}
    assert {"Program Files\\WindowsApps", "Users\\Default", "Windows\\WinSxS", "Windows\\System32\\drivers\\acme.sys",
            "Windows\\System32\\config\\SOFTWARE", "ProgramData\\Microsoft\\Windows\\WER",
            "Documents and Settings"} <= left
    assert "Data" not in plan.moved_aside
    d = plan.as_dict()
    assert d["relocations"]["C:\\Program Files\\Acme"] == "C:\\Program Files (x86)\\Acme"
    assert "C:\\ProgramData\\Acme" not in d["relocations"]
    assert d["totals"]["bytes_copied"] == 60 and d["windows_owned_skipped"] == {"Program Files": 1, "Windows": 2}


def test_baseline_keeps_x86_only_windows_files_out(source):
    base = PathListing([(p, False, 10) for p in SRC_FILES if "acme" not in p.lower() and "alice" not in p
                        and "Plugins" not in p])
    plan = FilePlanner(source, image(), baseline=base).run()
    assert plan.mode == "baseline"
    c = carries(plan)
    assert "Windows\\System32\\ntvdm.exe" not in c
    assert c["Windows\\System32\\acme32.dll"] == ("Windows\\SysWOW64\\acme32.dll", "copy")
    assert c["Users\\alice"] == ("Users\\alice", "rename")


def test_parse_wimlib_detailed():
    text = '''----------------------------------------------------------------------------
Full Path           = "/"
Short Name          = ""
Attributes          = 0x00000010
----------------------------------------------------------------------------
Full Path           = "/Program Files (x86)"
Short Name          = "PROGRA~2"
Attributes          = 0x00000011
----------------------------------------------------------------------------
Full Path           = "/Documents and Settings"
Short Name          = "DOCUME~1"
Attributes          = 0x00002416
----------------------------------------------------------------------------
Full Path           = "/Windows/notepad.exe"
Short Name          = ""
Attributes          = 0x00000020
	Unnamed data stream:
Hash              = 0x00
Uncompressed size = 254464 bytes
Compressed size   = 1 bytes
'''
    got = parse_detailed(text)
    assert got == [WimEntry("", True), WimEntry("Program Files (x86)", True, False, 0, "PROGRA~2"),
                   WimEntry("Documents and Settings", True, True, 0, "DOCUME~1"),
                   WimEntry("Windows\\notepad.exe", False, False, 254464)]
    lst = PathListing.from_wim(got)
    assert lst.get("program files (x86)").short == "PROGRA~2"
    assert lst.get("Documents and Settings").is_link and lst.children("Documents and Settings") is None


@pytest.mark.skipif(shutil.which("wimlib-imagex") is None, reason="wimlib-imagex not installed")
def test_list_image_with_real_wimlib(tmp_path):
    src = tmp_path / "img"
    (src / "Windows" / "System32").mkdir(parents=True)
    (src / "Windows" / "System32" / "a.dll").write_bytes(b"12345")
    (src / "Program Files (x86)" / "Empty").mkdir(parents=True)
    subprocess.run(["wimlib-imagex", "capture", str(src), str(tmp_path / "t.wim"), "t", "--no-acls"],
                   check=True, capture_output=True)
    lst = PathListing.from_wim(list_image(str(tmp_path / "t.wim"), 1))
    assert lst.get("Windows\\System32\\a.dll").size == 5
    assert lst.get("Program Files (x86)\\Empty").is_dir and lst.children("Program Files (x86)\\Empty") == {}
