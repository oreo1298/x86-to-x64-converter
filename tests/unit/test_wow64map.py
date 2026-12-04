"""WOW64 registry layout (DESIGN §6.1): one assertion per table row."""
import pytest

from x2x.hive.wow64map import SHARED_SOFTWARE, is_shared, map_classes, map_software, map_user_software, shared_root

CASES = [
    # default: redirected
    ("Acme\\Product", "WOW6432Node\\Acme\\Product", "redirected"),
    ("Microsoft\\Windows\\CurrentVersion\\Run", "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "redirected"),
    ("Microsoft\\Windows\\CurrentVersion\\Uninstall\\{X}",
     "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{X}", "redirected"),
    ("ODBC\\ODBC.INI\\Acme DSN", "WOW6432Node\\ODBC\\ODBC.INI\\Acme DSN", "redirected"),
    # shared under SOFTWARE (and their subkeys)
    ("Clients\\Mail\\Acme Mail", "Clients\\Mail\\Acme Mail", "shared"),
    ("Policies\\Acme", "Policies\\Acme", "shared"),
    ("RegisteredApplications", "RegisteredApplications", "shared"),
    ("Microsoft\\Windows\\CurrentVersion\\App Paths\\acme.exe",
     "Microsoft\\Windows\\CurrentVersion\\App Paths\\acme.exe", "shared"),
    ("Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1-2-3-1001",
     "Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1-2-3-1001", "shared"),
    ("Microsoft\\Windows NT\\CurrentVersion\\Fonts", "Microsoft\\Windows NT\\CurrentVersion\\Fonts", "shared"),
    ("Microsoft\\CTF\\TIP\\{T}", "Microsoft\\CTF\\TIP\\{T}", "shared"),
    ("Microsoft\\SystemCertificates\\ROOT", "Microsoft\\SystemCertificates\\ROOT", "shared"),
    # a sibling of a shared key is not shared
    ("Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
     "WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "redirected"),
    ("Microsoft\\CTF\\Assemblies", "WOW6432Node\\Microsoft\\CTF\\Assemblies", "redirected"),
    # prefix match is by component, not by string
    ("Microsoft\\OLEX", "WOW6432Node\\Microsoft\\OLEX", "redirected"),
    # Classes
    ("Classes\\CLSID\\{C}\\InprocServer32", "Classes\\WOW6432Node\\CLSID\\{C}\\InprocServer32", "classes-redirected"),
    ("Classes\\Interface\\{I}", "Classes\\WOW6432Node\\Interface\\{I}", "classes-redirected"),
    ("Classes\\DirectShow\\X", "Classes\\WOW6432Node\\DirectShow\\X", "classes-redirected"),
    ("Classes\\Media Type\\X", "Classes\\WOW6432Node\\Media Type\\X", "classes-redirected"),
    ("Classes\\MediaFoundation\\X", "Classes\\WOW6432Node\\MediaFoundation\\X", "classes-redirected"),
    ("Classes\\.acme", "Classes\\.acme", "classes-shared"),
    ("Classes\\Acme.Document\\shell\\open\\command", "Classes\\Acme.Document\\shell\\open\\command", "classes-shared"),
    ("Classes\\AppID\\{A}", "Classes\\AppID\\{A}", "classes-shared"),
    ("Classes\\TypeLib\\{T}\\1.0\\0\\win32", "Classes\\TypeLib\\{T}\\1.0\\0\\win32", "classes-shared"),
    ("classes\\clsid\\{C}", "Classes\\WOW6432Node\\clsid\\{C}", "classes-redirected"),
    ("", "", "root"),
]


@pytest.mark.parametrize("src,dst,disp", CASES)
def test_map_software(src, dst, disp):
    assert map_software(src) == (dst, disp)


def test_usrclass_and_ntuser():
    assert map_classes("CLSID\\{C}") == ("WOW6432Node\\CLSID\\{C}", "classes-redirected")
    assert map_classes("Acme.Document") == ("Acme.Document", "classes-shared")
    assert map_user_software("Software\\Acme\\Settings") == ("Software\\Acme\\Settings", "shared")


def test_helpers():
    assert is_shared("Microsoft\\RPC\\Internet")
    assert not is_shared("Acme")
    assert shared_root("microsoft\\windows nt\\currentversion\\print\\printers\\x") == \
        "Microsoft\\Windows NT\\CurrentVersion\\Print"
    assert shared_root("Acme") is None
    assert len(set(p.lower() for p in SHARED_SOFTWARE)) == len(SHARED_SOFTWARE)
