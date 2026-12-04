"""WinPE volume backend on real NTFS (GitHub windows-latest): 8.3 names, read-only files, junctions."""
import os
import subprocess
import sys

import pytest

pytestmark = [pytest.mark.windows, pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")]


@pytest.fixture
def vol(tmp_path):
    from x2x.backends.windows.volume import WindowsVolume
    return WindowsVolume(str(tmp_path))


def test_short_name_survives_rename_when_set_back(vol, tmp_path):
    vol.mkdir("Program Files")
    vol.mkdir("Program Files\\Acme Widgets Suite")
    vol.set_short_name("Program Files\\Acme Widgets Suite", "ACMEWI~1")
    assert vol.get_short_name("Program Files\\Acme Widgets Suite") == "ACMEWI~1"
    vol.mkdir("Program Files (x86)")
    vol.rename("Program Files\\Acme Widgets Suite", "Program Files (x86)\\Acme Widgets Suite")
    print("after rename:", vol.get_short_name("Program Files (x86)\\Acme Widgets Suite"))
    vol.set_short_name("Program Files (x86)\\Acme Widgets Suite", "ACMEWI~1")
    assert vol.get_short_name("Program Files (x86)\\Acme Widgets Suite") == "ACMEWI~1"


def test_taken_short_name_is_refused(vol):
    from x2x.stage.volume import VolumeError
    vol.mkdir("Long Name One")
    vol.mkdir("Long Name Two")
    vol.set_short_name("Long Name One", "LONGNA~1")
    with pytest.raises(VolumeError):
        vol.set_short_name("Long Name Two", "LONGNA~1")


def test_remove_read_only_file_and_tree(vol, tmp_path):
    vol.mkdir("d")
    vol.write_bytes("d\\bootmgr", b"x")
    os.chmod(tmp_path / "d" / "bootmgr", 0o444)
    vol.remove("d\\bootmgr")
    vol.write_bytes("d\\ro.txt", b"x")
    os.chmod(tmp_path / "d" / "ro.txt", 0o444)
    vol.remove("d")
    assert not vol.exists("d")


def test_remove_junction_keeps_its_target(vol, tmp_path):
    (tmp_path / "target").mkdir()
    (tmp_path / "target" / "keep.txt").write_bytes(b"keep")
    subprocess.run(["cmd", "/c", "mklink", "/J", str(tmp_path / "Documents and Settings"), str(tmp_path / "target")],
                   check=True, capture_output=True)
    vol.remove("Documents and Settings")
    assert not vol.exists("Documents and Settings")
    assert (tmp_path / "target" / "keep.txt").read_bytes() == b"keep"


def test_copy_digest_matches(vol):
    vol.mkdir("a")
    vol.write_bytes("a\\f.bin", os.urandom(4096))
    vol.copy("a", "b")
    assert vol.digest("a") == vol.digest("b")
