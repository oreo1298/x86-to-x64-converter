"""Where a key from a 32-bit Windows lands on 64-bit Windows (WOW64 registry layout).

Source: Microsoft Learn, "Registry Keys Affected by WOW64" (Windows 7+ semantics:
the "reflected" keys of Vista/2008 are gone; shared keys are shared). Subkeys
inherit their parent's behaviour unless listed. To be verified against the
oracle fixtures (TR-002): installing the same app on x86 and x64 must produce
the layout this module predicts.

Paths are hive-relative ("Acme\\Foo" in SOFTWARE, "CLSID\\{..}" in UsrClass.dat).
"""
from __future__ import annotations

from typing import Optional

WOW = "WOW6432Node"

# Classes subkeys that are redirected (everything else under Classes is shared).
REDIRECTED_CLASSES = ("CLSID", "Interface", "DirectShow", "Media Type", "MediaFoundation")

# SOFTWARE subkeys shared between the 32- and 64-bit views (paths relative to SOFTWARE).
SHARED_SOFTWARE = (
    "Clients",
    "Policies",
    "RegisteredApplications",
    "Microsoft\\COM3",
    "Microsoft\\Cryptography\\Calais\\Current",
    "Microsoft\\Cryptography\\Calais\\Readers",
    "Microsoft\\Cryptography\\Services",
    "Microsoft\\CTF\\SystemShared",
    "Microsoft\\CTF\\TIP",
    "Microsoft\\DFS",
    "Microsoft\\Driver Signing",
    "Microsoft\\EnterpriseCertificates",
    "Microsoft\\EventSystem",
    "Microsoft\\MSMQ",
    "Microsoft\\Non-Driver Signing",
    "Microsoft\\Notepad\\DefaultFonts",
    "Microsoft\\OLE",
    "Microsoft\\RAS",
    "Microsoft\\RPC",
    "Microsoft\\Shared Tools\\MSInfo",
    "Microsoft\\SystemCertificates",
    "Microsoft\\TermServLicensing",
    "Microsoft\\TransactionServer",
    "Microsoft\\Windows\\CurrentVersion\\App Paths",
    "Microsoft\\Windows\\CurrentVersion\\Control Panel\\Cursors\\Schemes",
    "Microsoft\\Windows\\CurrentVersion\\Explorer\\AutoplayHandlers",
    "Microsoft\\Windows\\CurrentVersion\\Explorer\\DriveIcons",
    "Microsoft\\Windows\\CurrentVersion\\Explorer\\KindMap",
    "Microsoft\\Windows\\CurrentVersion\\Group Policy",
    "Microsoft\\Windows\\CurrentVersion\\Policies",
    "Microsoft\\Windows\\CurrentVersion\\PreviewHandlers",
    "Microsoft\\Windows\\CurrentVersion\\Setup",
    "Microsoft\\Windows\\CurrentVersion\\Telephony\\Locations",
    "Microsoft\\Windows NT\\CurrentVersion\\Console",
    "Microsoft\\Windows NT\\CurrentVersion\\FontDpi",
    "Microsoft\\Windows NT\\CurrentVersion\\FontLink",
    "Microsoft\\Windows NT\\CurrentVersion\\FontMapper",
    "Microsoft\\Windows NT\\CurrentVersion\\Fonts",
    "Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes",
    "Microsoft\\Windows NT\\CurrentVersion\\Gre_Initialize",
    "Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
    "Microsoft\\Windows NT\\CurrentVersion\\Language Pack",
    "Microsoft\\Windows NT\\CurrentVersion\\NetworkCards",
    "Microsoft\\Windows NT\\CurrentVersion\\Perflib",
    "Microsoft\\Windows NT\\CurrentVersion\\Ports",
    "Microsoft\\Windows NT\\CurrentVersion\\Print",
    "Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
    "Microsoft\\Windows NT\\CurrentVersion\\Time Zones",
)

_SHARED = {p.lower() for p in SHARED_SOFTWARE}
_REDIR_CLASSES = {c.lower() for c in REDIRECTED_CLASSES}


def _split(path: str) -> list[str]:
    return [p for p in path.replace("/", "\\").split("\\") if p]


def map_software(path: str) -> tuple[str, str]:
    """x86 SOFTWARE-relative path -> (x64 SOFTWARE-relative path, disposition).

    disposition: 'redirected' | 'shared' | 'classes-redirected' | 'classes-shared' | 'root'
    """
    parts = _split(path)
    if not parts:
        return "", "root"
    if parts[0].lower() == "classes":
        rest, disp = map_classes("\\".join(parts[1:]))
        return "\\".join(["Classes"] + _split(rest)), disp
    low = [p.lower() for p in parts]
    for n in range(len(low), 0, -1):
        if "\\".join(low[:n]) in _SHARED:
            return "\\".join(parts), "shared"
    return "\\".join([WOW] + parts), "redirected"


def map_classes(path: str) -> tuple[str, str]:
    """Path relative to a Classes root (SOFTWARE\\Classes or UsrClass.dat) -> mapped path."""
    parts = _split(path)
    if parts and parts[0].lower() in _REDIR_CLASSES:
        return "\\".join([WOW] + parts), "classes-redirected"
    return "\\".join(parts), "classes-shared"


def map_user_software(path: str) -> tuple[str, str]:
    """NTUSER.DAT-relative path. HKCU\\Software is shared on Win7+; HKCU\\Software\\Classes is
    UsrClass.dat (see map_classes), so NTUSER paths map to themselves."""
    return "\\".join(_split(path)), "shared"


def is_shared(path: str) -> bool:
    return map_software(path)[1] in ("shared", "classes-shared")


def shared_root(path: str) -> Optional[str]:
    """The SHARED_SOFTWARE entry that covers `path`, if any (case as listed)."""
    low = [p.lower() for p in _split(path)]
    for n in range(len(low), 0, -1):
        k = "\\".join(low[:n])
        if k in _SHARED:
            return next(p for p in SHARED_SOFTWARE if p.lower() == k)
    return None
