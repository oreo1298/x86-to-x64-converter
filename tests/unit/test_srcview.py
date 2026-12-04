"""SourceView: case-insensitive resolution and the WOW64 System32 alias used by live mode."""
import os

from x2x.core.srcview import SourceView


def test_alias_reaches_a_directory_the_parent_does_not_list(tmp_path):
    # Simulates 32-bit Python on x64: listing C:\Windows shows System32 (redirected to SysWOW64
    # content), and the real one is only reachable as the unlisted virtual Windows\Sysnative.
    vol = tmp_path / "vol"
    (vol / "Windows" / "System32").mkdir(parents=True)                  # what a 32-bit process sees
    (vol / "Windows" / "System32" / "wow-only.dll").write_bytes(b"x")
    real64 = tmp_path / "sysnative"
    (real64 / "config").mkdir(parents=True)
    (real64 / "config" / "SYSTEM").write_bytes(b"regf")
    v = SourceView(str(vol), aliases={"Windows\\System32": str(real64)})
    assert v.isfile("windows\\system32\\CONFIG\\system")
    assert not v.exists("Windows\\System32\\wow-only.dll")
    assert v.listdir("Windows\\System32") == ["config"]
    assert [w[0] for w in v.walk("Windows\\System32")] == ["Windows\\System32", "Windows\\System32\\config"]
    assert v.isdir("Windows") and v.exists("Windows\\System32")
    # without the alias, the redirected view is what you get
    plain = SourceView(str(vol))
    assert not plain.exists("Windows\\System32\\config\\SYSTEM")
    assert SourceView(str(vol), aliases={"Windows\\System32": str(tmp_path / "missing")}).real("Windows\\System32") is None
    assert os.path.basename(v.real("Windows\\System32\\config")) == "config"
